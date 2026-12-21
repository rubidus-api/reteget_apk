package org.reteget.core;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URL;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.X509TrustManager;
import org.reteget.core.ssh.KnownHosts;
import org.reteget.core.ssh.SftpSession;
import org.reteget.core.ssh.SshConfig;
import org.reteget.core.ssh.SshIdentity;
import org.reteget.core.tls.TlsClient;
import org.reteget.core.tls.TlsConnection;

/**
 * Universal download engine handling HTTP, HTTPS, and FTP downloads
 * with redirect following, Content-Disposition extraction, speed calculation,
 * an in-tree TLS 1.3 / 1.2 engine for legacy Android devices (API 16 / Galaxy Note 2),
 * and cancellation support.
 *
 * <p>HTTP(S) downloads are written to {@code <name>.part} and renamed when complete. A body that
 * breaks off is continued with {@code Range} / {@code If-Range} (up to three times on its own,
 * and again when the caller passes a {@link Resume}). A 401 is answered with Basic or Digest
 * when the URL carries a user name and password ({@link HttpAuth}).
 *
 * <p>sftp:// downloads run over the in-tree SSH client ({@code org.reteget.core.ssh}) with the
 * same partial file and resume rules; the "validator" there is the remote file's size and time.
 * ftp://, ftpes:// and ftps:// go through {@link FtpClient}, resuming with REST.
 */
public class DownloadEngine {

    private static final int MAX_REDIRECTS = 7;
    /**
     * Limits on a response head: bytes per line (status, header or chunk-size line), header lines, and
     * bytes of all header lines together. github.com sends a 4 KB Content-Security-Policy line (2026).
     */
    static final int MAX_LINE = 32 * 1024;
    static final int MAX_HEADER_LINES = 200;
    static final int MAX_HEAD = 128 * 1024;
    private static final int CONNECT_TIMEOUT_MS = 15000;
    private static final int READ_TIMEOUT_MS = 30000;
    private static final Pattern FILENAME_PATTERN =
            Pattern.compile("filename\\s*=\\s*\"?([^\"\\;\\n]+)\"?", Pattern.CASE_INSENSITIVE);

    /** Suffix of the file a download is written to until it is complete. */
    public static final String PART_SUFFIX = ".part";

    /** {@link ResumeListener#onNotice}: the download continued from a partial file at the given byte. */
    public static final String NOTICE_RESUMED = "resumed";
    /** {@link ResumeListener#onNotice}: a partial file could not be continued; the download started over. */
    public static final String NOTICE_RESTARTED = "restarted";
    /** {@link ResumeListener#onNotice}: a password was sent with Basic over plain http. */
    public static final String NOTICE_CLEARTEXT_PASSWORD = "cleartext-password";

    public interface Listener {
        void onStart(String filename, long totalBytes);
        void onProgress(long bytesRead, long totalBytes, int percent, long bytesPerSec);
        void onComplete(File destinationFile);
        void onError(Exception ex);
        void onCancel();
    }

    /** A Listener that also learns what is needed to continue the download later. */
    public interface ResumeListener extends Listener {
        /**
         * The body is being written to {@code partPath}. {@code validator} is the If-Range value
         * for a later resume (null: the server gave none, so no resume), {@code totalBytes} the
         * file's size or -1. Called after {@link #onStart} for every accepted response.
         */
        void onPartial(String partPath, String validator, long totalBytes);

        /** One of the NOTICE_* values; {@code value} is the byte offset for {@link #NOTICE_RESUMED}. */
        void onNotice(String notice, long value);
    }

    /** What an earlier attempt left: the file name, the If-Range validator and the size. */
    public static final class Resume {
        public final String fileName;
        public final String validator;
        public final long total;

        public Resume(String fileName, String validator, long total) {
            this.fileName = fileName;
            this.validator = validator;
            this.total = total;
        }
    }

    /** Thrown inside the engine when cancel() was called; reported as onCancel. */
    private static final class CancelledException extends IOException {
        CancelledException() {
            super("Download cancelled");
        }
    }

    private volatile boolean cancelled = false;
    private volatile HttpURLConnection activeConnection;
    private volatile TlsConnection activeTlsConnection;
    private volatile String lastTlsSummary;
    private volatile Socket activePlainSocket;
    private volatile SftpSession activeSftp;
    private volatile FtpClient activeFtp;

    /** Pauses before the automatic resumes; package-private so tests can shorten them. */
    long[] backoffMs = { 2000, 5000, 10000 };

    // State of the current download, used only by the download thread.
    private Listener listener;
    private File dir;
    private String fileName;
    private String validator;
    private long knownTotal = -1;
    private boolean noRange;
    private long attemptBytes;
    private HttpAuth.Credentials credentials;
    private String credentialOrigin;
    private boolean cleartextNoticeSent;

    public void cancel() {
        cancelled = true;
        HttpURLConnection conn = activeConnection;
        if (conn != null) {
            try {
                conn.disconnect();
            } catch (Exception ignored) {}
        }
        TlsConnection tlsSock = activeTlsConnection;
        if (tlsSock != null) {
            try {
                tlsSock.close();
            } catch (Exception ignored) {}
        }
        Socket plainSock = activePlainSocket;
        if (plainSock != null) {
            try {
                plainSock.close();
            } catch (Exception ignored) {}
        }
        SftpSession sftp = activeSftp;
        if (sftp != null) sftp.abort();
        FtpClient ftp = activeFtp;
        if (ftp != null) ftp.abort();
    }

    private static volatile String appVersion = "";

    /** The app's version for the User-Agent; set once at start-up from the package's versionName. */
    public static void setAppVersion(String version) {
        appVersion = version == null ? "" : version.trim();
    }

    static String userAgent() {
        return (appVersion.length() > 0 ? "reteget/" + appVersion : "reteget") + " (Android Legacy)";
    }

    /**
     * Protocol, cipher and key exchange of the last connection made by the in-tree TLS
     * engine, or null when the download used the system TLS stack.
     */
    public String getLastTlsSummary() {
        return lastTlsSummary;
    }

    public boolean isCancelled() {
        return cancelled;
    }

    public void download(final String urlStr, final File destinationDir, final boolean insecure, final Listener listener) {
        download(urlStr, destinationDir, insecure, false, null, listener);
    }

    public void download(final String urlStr, final File destinationDir, final boolean insecure, final boolean forcePureTls, final Listener listener) {
        download(urlStr, destinationDir, insecure, forcePureTls, null, listener);
    }

    /** As above, continuing from the partial file {@code resume} describes when there is one. */
    public void download(final String urlStr, final File destinationDir, final boolean insecure, final boolean forcePureTls,
                         final Resume resume, final Listener listener) {
        download(urlStr, destinationDir, insecure, forcePureTls, resume, null, listener);
    }

    /**
     * As above; {@code sshKey} is the fingerprint of the key in {@link SshConfig#keys()} to log in
     * with for an sftp:// URL (null: password only).
     */
    public void download(final String urlStr, final File destinationDir, final boolean insecure, final boolean forcePureTls,
                         final Resume resume, final String sshKey, final Listener listener) {
        // Reset before the thread starts, so a cancel() that arrives first is not wiped out.
        cancelled = false;
        lastTlsSummary = null;
        new Thread(new Runnable() {
            @Override
            public void run() {
                execute(urlStr, destinationDir, insecure, forcePureTls, false, resume, sshKey, listener);
            }
        }, "DownloadThread").start();
    }

    /**
     * The whole download on the calling thread, reported through the listener; never throws.
     * {@code ownSocket} sends plain http through the engine's own socket code too (tests).
     */
    void execute(String urlStr, File destinationDir, boolean insecure, boolean forcePureTls, boolean ownSocket,
                 Resume resume, Listener l) {
        execute(urlStr, destinationDir, insecure, forcePureTls, ownSocket, resume, null, l);
    }

    void execute(String urlStr, File destinationDir, boolean insecure, boolean forcePureTls, boolean ownSocket,
                 Resume resume, String sshKey, Listener l) {
        listener = l;
        dir = destinationDir;
        fileName = null;
        validator = null;
        knownTotal = -1;
        noRange = false;
        credentials = null;
        cleartextNoticeSent = false;
        try {
            String lower = urlStr.toLowerCase(Locale.US);
            if (lower.startsWith("ftp://") || lower.startsWith("ftpes://") || lower.startsWith("ftps://")) {
                downloadFtp(urlStr, resume);
            } else if (urlStr.toLowerCase(Locale.US).startsWith("sftp://")) {
                downloadSftp(urlStr, resume, sshKey);
            } else {
                downloadHttp(urlStr, destinationDir, insecure, forcePureTls, ownSocket, resume, l);
            }
        } catch (Exception ex) {
            if (cancelled) {
                deletePart();
                if (l != null) l.onCancel();
            } else {
                if (validator == null) deletePart(); // nothing to continue from later
                if (l != null) l.onError(ex);
            }
        }
    }

    /** ftp://, ftpes:// and ftps:// with automatic resumes, like HTTP. */
    private void downloadFtp(String urlStr, Resume resume) throws IOException {
        if (resume != null && resume.fileName != null && resume.fileName.length() > 0) {
            fileName = resume.fileName;
            validator = resume.validator;
            knownTotal = resume.total;
        }
        URI uri;
        try {
            uri = new URI(urlStr);
        } catch (java.net.URISyntaxException e) {
            throw new IOException("Invalid FTP URL");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.US);
        String host = uri.getHost();
        if (host == null || host.length() == 0) throw new IOException("Invalid FTP URL: no host");
        int port = uri.getPort() > 0 ? uri.getPort() : FtpClient.defaultPort(scheme);
        HttpAuth.Credentials c = HttpAuth.credentials(uri.getRawUserInfo());
        String user = c == null ? "anonymous" : c.user;
        String password = c == null ? "anonymous@reteget.org" : c.password;
        String path = HttpAuth.percentDecode(uri.getRawPath() == null ? "" : uri.getRawPath());
        if (path.length() == 0 || path.endsWith("/")) {
            throw new IOException("The FTP address must name a file");
        }
        boolean secretInClear = FtpClient.FTP.equals(scheme) && c != null && c.password.length() > 0;

        int resumes = 0;
        while (true) {
            attemptBytes = 0;
            try {
                ftpAttempt(scheme, host, port, user, password, path, secretInClear);
                return;
            } catch (IOException e) {
                if (cancelled || attemptBytes == 0 || validator == null || resumes >= backoffMs.length) throw e;
                pause(backoffMs[resumes++]);
            }
        }
    }

    /** The trust manager for FTPS certificate checks; tests replace it. */
    static volatile javax.net.ssl.X509TrustManager ftpsTrustManagerForTest;
    /** The trust manager for HTTPS certificate checks; tests replace it. */
    static volatile javax.net.ssl.X509TrustManager httpsTrustManagerForTest;

    /** One FTP session: log in, compare the file with what the partial file came from, fetch the rest. */
    private void ftpAttempt(String scheme, String host, int port, String user, String password, String path,
                            boolean secretInClear) throws IOException {
        checkCancelled();
        boolean tls = !FtpClient.FTP.equals(scheme);
        String hostPort = TlsPins.key(scheme, host, port);
        org.reteget.core.tls.CertificatePolicy policy = null;
        if (tls) {
            X509TrustManager tm = ftpsTrustManagerForTest != null ? ftpsTrustManagerForTest : TlsHelper.getTrustManager(false);
            policy = TlsPins.get().policyFor(hostPort, tm);
        }
        FtpClient ftp = new FtpClient(scheme, host, port, user, password, policy);
        activeFtp = ftp;
        try {
            checkCancelled();
            try {
                ftp.connect(CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS);
            } catch (IOException e) {
                throw tls ? TlsPins.get().question(hostPort, e) : e;
            }
            lastTlsSummary = ftp.summary();
            if (secretInClear && !cleartextNoticeSent) {
                cleartextNoticeSent = true;
                notice(NOTICE_CLEARTEXT_PASSWORD, 0);
            }
            FtpClient.Info info = ftp.stat(path);
            String current = info.size >= 0 && info.modified != null ? info.size + ":" + info.modified : null;

            if (fileName == null) fileName = sanitizeFilename(path.substring(path.lastIndexOf('/') + 1));
            File part = partFile();
            long have = part.exists() ? part.length() : 0;
            boolean append = have > 0 && validator != null && validator.equals(current) && have <= info.size;
            if (have > 0 && validator != null && !append) notice(NOTICE_RESTARTED, 0);
            validator = current;
            knownTotal = info.size;
            long offset = append ? have : 0;

            if (!dir.exists()) dir.mkdirs();
            if (listener != null) listener.onStart(fileName, knownTotal);
            if (listener instanceof ResumeListener) {
                ((ResumeListener) listener).onPartial(part.getAbsolutePath(), validator, knownTotal);
            }

            Sink sink = null;
            try {
                if (append && offset == info.size) {
                    notice(NOTICE_RESUMED, offset);
                } else {
                    sink = new Sink(append, offset);
                    try {
                        ftp.retrieve(path, offset, info.size, sinkOf(sink));
                        if (append) notice(NOTICE_RESUMED, offset);
                    } catch (FtpClient.RestRefusedException e) {
                        // The server cannot start in the middle: fetch the whole file again.
                        sink.close();
                        notice(NOTICE_RESTARTED, 0);
                        sink = new Sink(false, 0);
                        ftp.retrieve(path, 0, info.size, sinkOf(sink));
                    }
                }
            } finally {
                if (sink != null) sink.close();
            }
            lastTlsSummary = ftp.summary();
            checkCancelled();
            finishPart(sink == null ? 0 : sink.speed);
            ftp.close();
        } finally {
            ftp.abort();
            activeFtp = null;
        }
    }

    private static FtpClient.Sink sinkOf(final Sink sink) {
        return new FtpClient.Sink() {
            public void write(byte[] b, int off, int len) throws IOException {
                sink.write(b, off, len);
            }
        };
    }

    /** HTTP(S) with the system stack, falling back to the in-tree TLS, and automatic resumes. */
    private void downloadHttp(String urlStr, File destinationDir, boolean insecure, boolean forcePureTls,
                              boolean ownSocket, Resume resume, Listener l) throws IOException {
        if (resume != null && resume.fileName != null && resume.fileName.length() > 0) {
            fileName = resume.fileName;
            validator = resume.validator;
            knownTotal = resume.total;
        }
        URL entered = new URL(urlStr);
        credentials = HttpAuth.credentials(entered);
        URL start = HttpAuth.withoutUserInfo(entered);
        credentialOrigin = HttpAuth.origin(start);
        boolean https = start.getProtocol().equalsIgnoreCase("https");
        boolean pinned = false;
        if (https && !insecure) {
            int startPort = start.getPort() >= 0 ? start.getPort() : start.getDefaultPort();
            pinned = TlsPins.get().get(TlsPins.key("https", start.getHost(), startPort)) != null;
        }
        boolean useOwn = ownSocket || (forcePureTls && https) || pinned;

        int resumes = 0;
        while (true) {
            attemptBytes = 0;
            try {
                if (useOwn) {
                    downloadOwnSocket(start, insecure);
                } else {
                    try {
                        downloadSystem(start, insecure);
                    } catch (IOException e) {
                        if (cancelled || !isSslError(e)) throw e;
                        // System SSL failed (e.g. self-signed HTTPS or legacy OpenSSL alert): use the
                        // in-tree TLS engine (1.3, then 1.2) with pinning, and keep using it for resumes.
                        useOwn = true;
                        downloadOwnSocket(start, insecure);
                    }
                }
                return;
            } catch (IOException e) {
                if (cancelled || attemptBytes == 0 || validator == null || resumes >= backoffMs.length) throw e;
                pause(backoffMs[resumes++]);
            }
        }
    }

    /** sftp:// with automatic resumes, like HTTP. */
    private void downloadSftp(String urlStr, Resume resume, String sshKey) throws IOException {
        if (resume != null && resume.fileName != null && resume.fileName.length() > 0) {
            fileName = resume.fileName;
            validator = resume.validator;
            knownTotal = resume.total;
        }
        URI uri;
        try {
            uri = new URI(urlStr);
        } catch (java.net.URISyntaxException e) {
            throw new IOException("Invalid SFTP URL");
        }
        String host = uri.getHost();
        if (host == null || host.length() == 0) throw new IOException("Invalid SFTP URL: no host");
        int port = uri.getPort() > 0 ? uri.getPort() : SftpSession.DEFAULT_PORT;
        HttpAuth.Credentials c = HttpAuth.credentials(uri.getRawUserInfo());
        if (c == null || c.user.length() == 0) {
            throw new IOException("An sftp:// address needs a user name, as in sftp://user:password@host/path");
        }
        String rawPath = uri.getRawPath() == null ? "" : uri.getRawPath();
        String path = SftpSession.remotePath(HttpAuth.percentDecode(rawPath));
        if (path.length() == 0 || path.endsWith("/")) {
            throw new IOException("The sftp:// address must name a file");
        }
        String password = uri.getRawUserInfo().indexOf(':') >= 0 ? c.password : null;

        int resumes = 0;
        while (true) {
            attemptBytes = 0;
            try {
                sftpAttempt(host, port, c.user, password, sshKey, path);
                return;
            } catch (IOException e) {
                if (cancelled || attemptBytes == 0 || validator == null || resumes >= backoffMs.length) throw e;
                pause(backoffMs[resumes++]);
            }
        }
    }

    /** One SFTP connection: log in, compare the file with what the partial file came from, fetch the rest. */
    private void sftpAttempt(String host, int port, String user, String password, String sshKey, String path)
            throws IOException {
        checkCancelled();
        String hostPort = KnownHosts.hostPort(host, port);
        KnownHosts hosts = SshConfig.knownHosts();
        SshIdentity identity = sshKey == null || sshKey.length() == 0 ? null : SshConfig.keys().identity(sshKey);
        SftpSession session = SftpSession.create();
        activeSftp = session;
        try {
            checkCancelled();
            session.connect(host, port, CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS, user, password, identity,
                    hosts.checkFor(hostPort), hosts.keyTypeFor(hostPort));
            lastTlsSummary = session.summary();
            SftpSession.FileInfo info = session.stat(path);
            String current = info.size >= 0 && info.mtime >= 0 ? info.size + ":" + info.mtime : null;

            if (fileName == null) fileName = sanitizeFilename(path.substring(path.lastIndexOf('/') + 1));
            File part = partFile();
            long have = part.exists() ? part.length() : 0;
            boolean append = have > 0 && validator != null && validator.equals(current) && have <= info.size;
            if (have > 0 && validator != null && !append) notice(NOTICE_RESTARTED, 0);
            validator = current;
            knownTotal = info.size;
            long offset = append ? have : 0;

            if (!dir.exists()) dir.mkdirs();
            if (listener != null) listener.onStart(fileName, knownTotal);
            if (listener instanceof ResumeListener) {
                ((ResumeListener) listener).onPartial(part.getAbsolutePath(), validator, knownTotal);
            }
            if (append) notice(NOTICE_RESUMED, offset);

            final Sink sink = new Sink(append, offset);
            try {
                if (!(append && offset == info.size)) {
                    session.read(path, offset, info.size, new SftpSession.Sink() {
                        public void write(byte[] b, int off, int len) throws IOException {
                            sink.write(b, off, len);
                        }
                    });
                }
            } finally {
                sink.close();
            }
            checkCancelled();
            finishPart(sink.speed);
            session.close();
        } finally {
            session.abort();
            activeSftp = null;
        }
    }

    /** One attempt with HttpURLConnection. */
    private void downloadSystem(URL start, boolean insecure) throws IOException {
        URL url = start;
        int redirects = 0;
        String authorization = null;
        while (true) {
            checkCancelled();
            if ("https".equalsIgnoreCase(url.getProtocol()) && !insecure) {
                int port = url.getPort() >= 0 ? url.getPort() : url.getDefaultPort();
                if (TlsPins.get().get(TlsPins.key("https", url.getHost(), port)) != null) {
                    throw new javax.net.ssl.SSLException("pinned certificate");
                }
            }
            long offset = rangeOffset();
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            activeConnection = conn;
            try {
                conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
                conn.setReadTimeout(READ_TIMEOUT_MS);
                conn.setInstanceFollowRedirects(false); // handle manually for HTTP->HTTPS or S3 redirects
                conn.setRequestProperty("User-Agent", userAgent());
                conn.setRequestProperty("Accept-Encoding", "identity"); // Ensure raw Content-Length
                if (offset > 0) {
                    conn.setRequestProperty("Range", "bytes=" + offset + "-");
                    conn.setRequestProperty("If-Range", validator);
                }
                if (authorization != null) conn.setRequestProperty("Authorization", authorization);

                TlsHelper.configureConnection(conn, insecure);

                int code = conn.getResponseCode();

                if (isRedirect(code)) {
                    url = nextHop(url, conn.getHeaderField("Location"), code, ++redirects);
                    authorization = null;
                    continue;
                }
                if (code == 401) {
                    authorization = authorize(url, "GET", headerValues(conn, "WWW-Authenticate"), authorization);
                    continue;
                }

                int action = offset > 0 ? HttpResume.decide(offset, knownTotal, code, conn.getHeaderField("Content-Range")) : 0;
                if (action == HttpResume.REREQUEST) {
                    dropPartAndRetryWithoutRange();
                    continue;
                }
                if (action == HttpResume.COMPLETE) {
                    finishPart(0);
                    return;
                }
                if (code < 200 || code >= 300) {
                    throw new IOException("HTTP server returned error response: " + code + " " + conn.getResponseMessage());
                }

                boolean append = action == HttpResume.APPEND;
                long length = conn.getContentLength();
                if (length < 0) length = parseLong(conn.getHeaderField("Content-Length"));
                accept(url, conn.getHeaderField("Content-Disposition"), append, offset, length,
                        conn.getHeaderField("Content-Range"), conn.getHeaderField("ETag"), conn.getHeaderField("Last-Modified"));

                String encoding = conn.getContentEncoding();
                boolean identity = encoding == null || encoding.equalsIgnoreCase("identity");
                Sink sink = new Sink(append, append ? offset : 0);
                InputStream in = new BufferedInputStream(conn.getInputStream(), 16384);
                try {
                    copy(in, sink, identity ? length : -1);
                } finally {
                    sink.close();
                    try { in.close(); } catch (Exception ignored) {}
                }
                if (identity && length > 0 && sink.written != length) {
                    throw new EOFException("Download incomplete: received " + sink.written + " of " + length + " bytes");
                }
                finishPart(sink.speed);
                return;
            } finally {
                conn.disconnect();
                activeConnection = null;
            }
        }
    }

    private TlsConnection connectHttps(String host, int port, boolean insecure) throws IOException {
        if (insecure) {
            return TlsClient.connect(host, port, READ_TIMEOUT_MS, org.reteget.core.tls.CertificatePolicy.insecure());
        }
        String pinKey = TlsPins.key("https", host, port);
        X509TrustManager tm = httpsTrustManagerForTest != null ? httpsTrustManagerForTest : TlsHelper.getTrustManager(false);
        org.reteget.core.tls.CertificatePolicy policy = TlsPins.get().policyFor(pinKey, tm);
        try {
            return TlsClient.connect(host, port, READ_TIMEOUT_MS, policy);
        } catch (IOException e) {
            throw TlsPins.get().question(pinKey, e);
        }
    }

    /** One attempt with the engine's own socket code: the in-tree TLS for https, a plain socket for http. */
    private void downloadOwnSocket(URL start, boolean insecure) throws IOException {
        URL url = start;
        int redirects = 0;
        String authorization = null;
        while (true) {
            checkCancelled();
            long offset = rangeOffset();
            String host = url.getHost();
            boolean isHttps = url.getProtocol().equalsIgnoreCase("https");
            int port = url.getPort() >= 0 ? url.getPort() : url.getDefaultPort();
            TlsConnection tls = null;
            Socket plain = null;
            try {
                InputStream sockIn;
                OutputStream sockOut;
                if (isHttps) {
                    tls = connectHttps(host, port, insecure);
                    activeTlsConnection = tls;
                    lastTlsSummary = tls.getSummary();
                    sockIn = tls.getInputStream();
                    sockOut = tls.getOutputStream();
                } else {
                    plain = new Socket();
                    activePlainSocket = plain;
                    plain.connect(new InetSocketAddress(host, port), CONNECT_TIMEOUT_MS);
                    plain.setSoTimeout(READ_TIMEOUT_MS);
                    sockIn = plain.getInputStream();
                    sockOut = plain.getOutputStream();
                }
                checkCancelled();

                StringBuilder req = new StringBuilder();
                req.append("GET ").append(HttpAuth.requestTarget(url)).append(" HTTP/1.1\r\n");
                req.append("Host: ").append(host);
                if (url.getPort() >= 0 && url.getPort() != url.getDefaultPort()) req.append(':').append(url.getPort());
                req.append("\r\n");
                req.append("User-Agent: ").append(userAgent()).append("\r\n");
                req.append("Accept-Encoding: identity\r\n");
                if (offset > 0) {
                    req.append("Range: bytes=").append(offset).append("-\r\n");
                    req.append("If-Range: ").append(validator).append("\r\n");
                }
                if (authorization != null) req.append("Authorization: ").append(authorization).append("\r\n");
                req.append("Connection: close\r\n\r\n");
                sockOut.write(req.toString().getBytes("UTF-8"));
                sockOut.flush();

                InputStream in = new BufferedInputStream(sockIn, 16384);
                String statusLine = readLine(in);
                if (statusLine == null || !statusLine.startsWith("HTTP/")) {
                    throw new IOException("Invalid HTTP response from server: " + statusLine);
                }
                String[] statusParts = statusLine.split(" ");
                if (statusParts.length < 2) {
                    throw new IOException("Invalid HTTP status line: " + statusLine);
                }
                int code;
                try {
                    code = Integer.parseInt(statusParts[1]);
                } catch (NumberFormatException e) {
                    throw new IOException("Cannot parse HTTP status code: " + statusParts[1]);
                }
                Map<String, String> headers = new HashMap<String, String>();
                List<String> challenges = new ArrayList<String>();
                String headerLine;
                int headerLines = 0;
                long headBytes = 0;
                while ((headerLine = readLine(in)) != null && !headerLine.isEmpty()) {
                    checkHead(++headerLines, headBytes += headerLine.length());
                    int colon = headerLine.indexOf(':');
                    if (colon > 0) {
                        String key = headerLine.substring(0, colon).trim().toLowerCase(Locale.US);
                        String val = headerLine.substring(colon + 1).trim();
                        headers.put(key, val);
                        if (key.equals("www-authenticate")) challenges.add(val);
                    }
                }

                if (isRedirect(code)) {
                    url = nextHop(url, headers.get("location"), code, ++redirects);
                    authorization = null;
                    continue;
                }
                if (code == 401) {
                    authorization = authorize(url, "GET", challenges, authorization);
                    continue;
                }

                int action = offset > 0 ? HttpResume.decide(offset, knownTotal, code, headers.get("content-range")) : 0;
                if (action == HttpResume.REREQUEST) {
                    dropPartAndRetryWithoutRange();
                    continue;
                }
                if (action == HttpResume.COMPLETE) {
                    finishPart(0);
                    return;
                }
                if (code < 200 || code >= 300) {
                    throw new IOException("HTTP server returned error: " + statusLine);
                }

                boolean append = action == HttpResume.APPEND;
                boolean chunked = headers.containsKey("transfer-encoding")
                        && headers.get("transfer-encoding").toLowerCase(Locale.US).contains("chunked");
                long length = chunked ? -1 : parseLong(headers.get("content-length"));
                accept(url, headers.get("content-disposition"), append, offset, length,
                        headers.get("content-range"), headers.get("etag"), headers.get("last-modified"));

                Sink sink = new Sink(append, append ? offset : 0);
                try {
                    if (chunked) {
                        copyChunked(in, sink);
                    } else {
                        copy(in, sink, length);
                    }
                } finally {
                    sink.close();
                }
                // A body cut short (connection closed early, or by an attacker) is never a success.
                if (!chunked && length > 0 && sink.written != length) {
                    throw new EOFException("Download incomplete: received " + sink.written + " of " + length + " bytes");
                }
                finishPart(sink.speed);
                return;
            } finally {
                if (tls != null) {
                    try { tls.close(); } catch (Exception ignored) {}
                }
                if (plain != null) {
                    try { plain.close(); } catch (Exception ignored) {}
                }
                activeTlsConnection = null;
                activePlainSocket = null;
            }
        }
    }

    // --- Folder listings (RFC-0005) ---

    /** Largest listing read (FTP data, HTTP body). */
    static final int MAX_LISTING_BYTES = 4 * 1024 * 1024;
    private volatile List<String> lastUnparsedLines = java.util.Collections.emptyList();

    /** Lines from the most recent FTP LIST response that could not be parsed. */
    public List<String> getLastUnparsedLines() {
        return lastUnparsedLines;
    }

    /**
     * The entries of the folder at {@code folderUrl} (a trailing '/' is added when missing):
     * SFTP, FTP/FTPS (MLSD or LIST), or http(s) through WebDAV PROPFIND and else the HTML index
     * page. Questions (host keys, certificates, passphrases, https to http) come up as
     * {@link UserQuestion} exceptions, as in a download. Runs on the calling thread; {@link #cancel}
     * stops it.
     */
    public List<RemoteEntry> list(String folderUrl, boolean insecure, String sshKey) throws IOException {
        credentials = null;
        cleartextNoticeSent = true; // no notices for a listing
        lastUnparsedLines = java.util.Collections.emptyList();
        String url = Listings.asFolder(folderUrl.trim());
        String lower = url.toLowerCase(Locale.US);
        try {
            if (lower.startsWith("sftp://")) return listSftp(url, sshKey);
            if (lower.startsWith("ftp://") || lower.startsWith("ftpes://") || lower.startsWith("ftps://")) return listFtp(url);
            if (lower.startsWith("http://") || lower.startsWith("https://")) return listHttp(url, insecure);
            throw new IOException("Folders can be listed over sftp, ftp, ftpes, ftps, http and https");
        } catch (IOException e) {
            if (cancelled) throw new CancelledException();
            throw e;
        }
    }

    private List<RemoteEntry> listSftp(String url, String sshKey) throws IOException {
        URI uri;
        try {
            uri = new URI(url);
        } catch (java.net.URISyntaxException e) {
            throw new IOException("Invalid SFTP URL");
        }
        String host = uri.getHost();
        if (host == null || host.length() == 0) throw new IOException("Invalid SFTP URL: no host");
        int port = uri.getPort() > 0 ? uri.getPort() : SftpSession.DEFAULT_PORT;
        HttpAuth.Credentials c = HttpAuth.credentials(uri.getRawUserInfo());
        if (c == null || c.user.length() == 0) {
            throw new IOException("An sftp:// address needs a user name, as in sftp://user:password@host/path");
        }
        String password = uri.getRawUserInfo().indexOf(':') >= 0 ? c.password : null;
        String path = SftpSession.remotePath(HttpAuth.percentDecode(uri.getRawPath() == null ? "/" : uri.getRawPath()));
        String hostPort = KnownHosts.hostPort(host, port);
        KnownHosts hosts = SshConfig.knownHosts();
        SshIdentity identity = sshKey == null || sshKey.length() == 0 ? null : SshConfig.keys().identity(sshKey);
        SftpSession session = SftpSession.create();
        activeSftp = session;
        try {
            checkCancelled();
            session.connect(host, port, CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS, c.user, password, identity,
                    hosts.checkFor(hostPort), hosts.keyTypeFor(hostPort));
            lastTlsSummary = session.summary();
            List<RemoteEntry> out = new ArrayList<RemoteEntry>();
            for (SftpSession.DirEntry e : session.list(path, Listings.MAX_ENTRIES)) {
                if (!Listings.usableName(e.name)) continue;
                out.add(new RemoteEntry(e.name, e.directory, e.directory ? -1 : e.size,
                        e.mtime > 0 ? e.mtime * 1000 : 0, Listings.child(url, e.name, e.directory)));
            }
            session.close();
            return out;
        } finally {
            session.abort();
            activeSftp = null;
        }
    }

    private List<RemoteEntry> listFtp(String url) throws IOException {
        URI uri;
        try {
            uri = new URI(url);
        } catch (java.net.URISyntaxException e) {
            throw new IOException("Invalid FTP URL");
        }
        String scheme = uri.getScheme().toLowerCase(Locale.US);
        String host = uri.getHost();
        if (host == null || host.length() == 0) throw new IOException("Invalid FTP URL: no host");
        int port = uri.getPort() > 0 ? uri.getPort() : FtpClient.defaultPort(scheme);
        HttpAuth.Credentials c = HttpAuth.credentials(uri.getRawUserInfo());
        String user = c == null ? "anonymous" : c.user;
        String password = c == null ? "anonymous@reteget.org" : c.password;
        String path = HttpAuth.percentDecode(uri.getRawPath() == null || uri.getRawPath().length() == 0 ? "/" : uri.getRawPath());
        boolean tls = !FtpClient.FTP.equals(scheme);
        String hostPort = TlsPins.key(scheme, host, port);
        org.reteget.core.tls.CertificatePolicy policy = null;
        if (tls) {
            X509TrustManager tm = ftpsTrustManagerForTest != null ? ftpsTrustManagerForTest : TlsHelper.getTrustManager(false);
            policy = TlsPins.get().policyFor(hostPort, tm);
        }
        FtpClient ftp = new FtpClient(scheme, host, port, user, password, policy);
        activeFtp = ftp;
        try {
            checkCancelled();
            try {
                ftp.connect(CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS);
            } catch (IOException e) {
                throw tls ? TlsPins.get().question(hostPort, e) : e;
            }
            lastTlsSummary = ftp.summary();
            FtpClient.Listing l = ftp.list(path, MAX_LISTING_BYTES);
            ftp.close();
            if (l.mlsd) return Listings.parseMlsd(l.text, url);
            List<String> unparsed = new ArrayList<String>();
            List<RemoteEntry> out = Listings.parseList(l.text, url, System.currentTimeMillis(), unparsed);
            lastUnparsedLines = java.util.Collections.unmodifiableList(unparsed);
            return out;
        } finally {
            ftp.abort();
            activeFtp = null;
        }
    }

    private List<RemoteEntry> listHttp(String url, boolean insecure) throws IOException {
        URL entered = new URL(url);
        credentials = HttpAuth.credentials(entered);
        URL start = HttpAuth.withoutUserInfo(entered);
        credentialOrigin = HttpAuth.origin(start);
        String userInfo = entered.getUserInfo();
        Fetched dav = fetch(start, "PROPFIND", Listings.PROPFIND_BODY, insecure);
        if (dav.code == 207) {
            return Listings.parseDav(dav.text(), withUserInfo(dav.url, userInfo));
        }
        Fetched page = dav.code >= 200 && dav.code < 300 && dav.looksLikeHtml() ? dav : fetch(start, "GET", null, insecure);
        if (page.code < 200 || page.code >= 300) {
            throw new IOException("HTTP server returned error: " + page.status);
        }
        return Listings.parseHtmlIndex(page.text(), withUserInfo(page.url, userInfo));
    }

    /** The folder address a listing's entries are built on: where the redirects led, with the user info back. */
    private static String withUserInfo(URL url, String userInfo) {
        String s = Listings.asFolder(url.toString());
        if (userInfo == null || userInfo.length() == 0) return s;
        int scheme = s.indexOf("://");
        return s.substring(0, scheme + 3) + userInfo + "@" + s.substring(scheme + 3);
    }

    /** A small HTTP response read whole. */
    static final class Fetched {
        int code;
        String status;
        URL url;
        String contentType;
        byte[] body;

        String text() throws java.io.UnsupportedEncodingException {
            return new String(body, "UTF-8");
        }

        boolean looksLikeHtml() {
            return contentType != null && contentType.toLowerCase(Locale.US).contains("html");
        }
    }

    /**
     * One request over the engine's own socket code (HttpURLConnection refuses PROPFIND), with
     * redirects (https to http only when allowed) and Basic/Digest as for downloads.
     */
    private Fetched fetch(URL start, String method, String body, boolean insecure) throws IOException {
        URL url = start;
        int redirects = 0;
        String authorization = null;
        while (true) {
            checkCancelled();
            String host = url.getHost();
            boolean isHttps = url.getProtocol().equalsIgnoreCase("https");
            int port = url.getPort() >= 0 ? url.getPort() : url.getDefaultPort();
            TlsConnection tls = null;
            Socket plain = null;
            try {
                InputStream sockIn;
                OutputStream sockOut;
                if (isHttps) {
                    tls = connectHttps(host, port, insecure);
                    activeTlsConnection = tls;
                    lastTlsSummary = tls.getSummary();
                    sockIn = tls.getInputStream();
                    sockOut = tls.getOutputStream();
                } else {
                    plain = new Socket();
                    activePlainSocket = plain;
                    plain.connect(new InetSocketAddress(host, port), CONNECT_TIMEOUT_MS);
                    plain.setSoTimeout(READ_TIMEOUT_MS);
                    sockIn = plain.getInputStream();
                    sockOut = plain.getOutputStream();
                }
                checkCancelled();
                byte[] payload = body == null ? null : body.getBytes("UTF-8");
                StringBuilder req = new StringBuilder();
                req.append(method).append(' ').append(HttpAuth.requestTarget(url)).append(" HTTP/1.1\r\n");
                req.append("Host: ").append(host);
                if (url.getPort() >= 0 && url.getPort() != url.getDefaultPort()) req.append(':').append(url.getPort());
                req.append("\r\n");
                req.append("User-Agent: ").append(userAgent()).append("\r\n");
                req.append("Accept-Encoding: identity\r\n");
                if ("PROPFIND".equals(method)) req.append("Depth: 1\r\n");
                if (payload != null) {
                    req.append("Content-Type: application/xml; charset=utf-8\r\n");
                    req.append("Content-Length: ").append(payload.length).append("\r\n");
                }
                if (authorization != null) req.append("Authorization: ").append(authorization).append("\r\n");
                req.append("Connection: close\r\n\r\n");
                sockOut.write(req.toString().getBytes("UTF-8"));
                if (payload != null) sockOut.write(payload);
                sockOut.flush();

                InputStream in = new BufferedInputStream(sockIn, 16384);
                String statusLine = readLine(in);
                if (statusLine == null || !statusLine.startsWith("HTTP/")) {
                    throw new IOException("Invalid HTTP response from server: " + statusLine);
                }
                String[] parts = statusLine.split(" ");
                int code;
                try {
                    code = Integer.parseInt(parts.length > 1 ? parts[1] : "");
                } catch (NumberFormatException e) {
                    throw new IOException("Invalid HTTP status line: " + statusLine);
                }
                Map<String, String> headers = new HashMap<String, String>();
                List<String> challenges = new ArrayList<String>();
                String headerLine;
                int headerLines = 0;
                long headBytes = 0;
                while ((headerLine = readLine(in)) != null && !headerLine.isEmpty()) {
                    checkHead(++headerLines, headBytes += headerLine.length());
                    int colon = headerLine.indexOf(':');
                    if (colon > 0) {
                        String key = headerLine.substring(0, colon).trim().toLowerCase(Locale.US);
                        String val = headerLine.substring(colon + 1).trim();
                        headers.put(key, val);
                        if (key.equals("www-authenticate")) challenges.add(val);
                    }
                }
                if (isRedirect(code)) {
                    url = nextHop(url, headers.get("location"), code, ++redirects);
                    authorization = null;
                    if (code == 303) {
                        method = "GET";
                        body = null;
                    }
                    continue;
                }
                if (code == 401) {
                    authorization = authorize(url, method, challenges, authorization);
                    continue;
                }
                Fetched f = new Fetched();
                f.code = code;
                f.status = statusLine;
                f.url = url;
                f.contentType = headers.get("content-type");
                ByteArrayOutputStream b = new ByteArrayOutputStream();
                boolean chunked = headers.containsKey("transfer-encoding")
                        && headers.get("transfer-encoding").toLowerCase(Locale.US).contains("chunked");
                long length = chunked ? -1 : parseLong(headers.get("content-length"));
                if (length > MAX_LISTING_BYTES) throw new IOException("The folder listing is larger than 4 MB");
                if (chunked) {
                    readChunked(in, b);
                } else {
                    byte[] buf = new byte[16384];
                    int n;
                    while ((length < 0 || b.size() < length) && (n = in.read(buf, 0,
                            length < 0 ? buf.length : (int) Math.min(buf.length, length - b.size()))) != -1) {
                        b.write(buf, 0, n);
                        if (b.size() > MAX_LISTING_BYTES) throw new IOException("The folder listing is larger than 4 MB");
                    }
                }
                f.body = b.toByteArray();
                return f;
            } finally {
                if (tls != null) {
                    try { tls.close(); } catch (Exception ignored) {}
                }
                if (plain != null) {
                    try { plain.close(); } catch (Exception ignored) {}
                }
                activeTlsConnection = null;
                activePlainSocket = null;
            }
        }
    }

    private void readChunked(InputStream in, ByteArrayOutputStream b) throws IOException {
        byte[] buf = new byte[16384];
        while (true) {
            checkCancelled();
            String h = readLine(in);
            if (h == null) throw new EOFException("The listing ended without its final chunk");
            h = h.trim();
            if (h.isEmpty()) continue;
            int semi = h.indexOf(';');
            if (semi > 0) h = h.substring(0, semi).trim();
            int size;
            try {
                size = Integer.parseInt(h, 16);
            } catch (NumberFormatException e) {
                throw new IOException("Invalid chunk size: " + h);
            }
            if (size == 0) return;
            if (size < 0 || b.size() + (long) size > MAX_LISTING_BYTES) throw new IOException("The folder listing is larger than 4 MB");
            int rem = size;
            while (rem > 0) {
                int n = in.read(buf, 0, Math.min(rem, buf.length));
                if (n == -1) throw new EOFException("Premature EOF in chunked body");
                b.write(buf, 0, n);
                rem -= n;
            }
            readLine(in);
        }
    }

    // --- Shared steps ---

    private static boolean isRedirect(int code) {
        return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
    }

    /** Origins (http://host:port, space separated) that an https download may be redirected to. */
    private volatile String allowedHttp;

    /**
     * Lets the next download follow a redirect from https to these plain http origins
     * (space separated, as {@link HttpAuth#origin}); any other such redirect stops it with a
     * {@link RedirectQuestion}. Null allows none.
     */
    public void allowHttpRedirects(String origins) {
        allowedHttp = origins;
    }

    static boolean originListed(String list, String origin) {
        if (list == null) return false;
        for (String o : list.split(" ")) {
            if (o.equals(origin)) return true;
        }
        return false;
    }

    private URL nextHop(URL from, String location, int code, int redirects) throws IOException {
        if (location == null || location.isEmpty()) {
            throw new IOException("HTTP redirect " + code + " without Location header");
        }
        if (redirects >= MAX_REDIRECTS) {
            throw new IOException("Too many HTTP redirects (limit: " + MAX_REDIRECTS + ")");
        }
        // Resolve relative redirect URLs against the current URL; credentials in a Location are ignored.
        URL next = HttpAuth.withoutUserInfo(new URL(from, location));
        if ("https".equalsIgnoreCase(from.getProtocol()) && "http".equalsIgnoreCase(next.getProtocol())
                && !originListed(allowedHttp, HttpAuth.origin(next))) {
            throw new RedirectQuestion(from.getHost(), next.toString());
        }
        return next;
    }

    /** The Authorization value answering a 401 for {@code url}, or an IOException / HttpAuthQuestion. */
    private String authorize(URL url, String method, List<String> challenges, String previous) throws IOException {
        if (!HttpAuth.hasSupportedChallenge(challenges)) {
            throw new IOException("HTTP 401: unsupported authentication (" + schemesOf(challenges) + ")");
        }
        String origin = HttpAuth.origin(url);
        HttpAuth.Credentials activeCreds;
        if (credentials != null) {
            if (previous != null) {
                throw new IOException("Authentication failed (HTTP 401): check the user name and password");
            }
            if (!origin.equals(credentialOrigin)) {
                throw new IOException("HTTP 401 from " + url.getHost()
                        + ": the user name and password are only sent to the address they were given for");
            }
            activeCreds = credentials;
        } else {
            if (previous != null) {
                HttpAuth.removeSessionCredentials(origin);
                throw new HttpAuthQuestion(origin, HttpAuth.realmOf(challenges), HttpAuth.isBasicOnly(challenges), true);
            }
            activeCreds = HttpAuth.getSessionCredentials(origin);
            if (activeCreds == null) {
                throw new HttpAuthQuestion(origin, HttpAuth.realmOf(challenges), HttpAuth.isBasicOnly(challenges), false);
            }
        }
        HttpAuth.Answer answer = HttpAuth.answer(challenges, activeCreds, method, HttpAuth.requestTarget(url));
        if (answer == null) {
            throw new IOException("HTTP 401: unsupported authentication (" + schemesOf(challenges) + ")");
        }
        if (answer.basic && url.getProtocol().equalsIgnoreCase("http") && !cleartextNoticeSent) {
            cleartextNoticeSent = true;
            notice(NOTICE_CLEARTEXT_PASSWORD, 0);
        }
        return answer.header;
    }

    private static String schemesOf(List<String> challenges) {
        StringBuilder sb = new StringBuilder();
        for (HttpAuth.Challenge c : HttpAuth.parseChallenges(challenges)) {
            if (sb.length() > 0) sb.append(", ");
            sb.append(c.scheme);
        }
        return sb.length() > 0 ? sb.toString() : "no challenge";
    }

    private static List<String> headerValues(HttpURLConnection conn, String name) {
        List<String> out = new ArrayList<String>();
        Map<String, List<String>> fields = conn.getHeaderFields();
        if (fields == null) return out;
        for (Map.Entry<String, List<String>> e : fields.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(name) && e.getValue() != null) out.addAll(e.getValue());
        }
        return out;
    }

    /** Where a range request starts: the partial file's length, or 0 for a full request. */
    private long rangeOffset() {
        if (noRange || validator == null || fileName == null) return 0;
        File part = partFile();
        return part.exists() ? part.length() : 0;
    }

    private void dropPartAndRetryWithoutRange() {
        noRange = true;
        deletePart();
        notice(NOTICE_RESTARTED, 0);
    }

    /** An accepted 2xx response: fix the file name, validator and size, and tell the listener. */
    private void accept(URL url, String contentDisposition, boolean append, long offset, long bodyLength,
                        String contentRange, String etag, String lastModified) throws IOException {
        if (fileName == null) fileName = extractFilename(url.toString(), contentDisposition);
        if (append) {
            long[] r = HttpResume.parseContentRange(contentRange);
            if (knownTotal < 0 && r != null && r[2] >= 0) knownTotal = r[2];
        } else {
            if (offset > 0) notice(NOTICE_RESTARTED, 0);
            validator = HttpResume.validator(etag, lastModified);
            knownTotal = bodyLength;
            noRange = false;
        }
        if (!dir.exists()) dir.mkdirs();
        if (listener != null) listener.onStart(fileName, knownTotal);
        if (listener instanceof ResumeListener) {
            ((ResumeListener) listener).onPartial(partFile().getAbsolutePath(), validator, knownTotal);
        }
        if (append) notice(NOTICE_RESUMED, offset);
    }

    /** The partial file holds the whole download: check its size and give it its real name. */
    private void finishPart(long speed) throws IOException {
        File part = partFile();
        long len = part.length();
        if (knownTotal > 0 && len != knownTotal) {
            throw new EOFException("Download incomplete: have " + len + " of " + knownTotal + " bytes");
        }
        File target = new File(dir, fileName);
        if (target.exists() && !target.delete()) {
            throw new IOException("Could not replace the existing " + fileName);
        }
        if (!part.renameTo(target)) {
            throw new IOException("Could not rename the finished download to " + fileName);
        }
        if (listener != null) {
            listener.onProgress(len, knownTotal, knownTotal > 0 ? 100 : -1, speed);
            listener.onComplete(target);
        }
    }

    private File partFile() {
        return new File(dir, fileName + PART_SUFFIX);
    }

    private void deletePart() {
        if (dir != null && fileName != null) {
            File part = partFile();
            if (part.exists()) part.delete();
        }
    }

    private void notice(String kind, long value) {
        if (listener instanceof ResumeListener) ((ResumeListener) listener).onNotice(kind, value);
    }

    private void checkCancelled() throws IOException {
        if (cancelled) throw new CancelledException();
    }

    private void pause(long ms) throws IOException {
        long end = System.currentTimeMillis() + ms;
        while (System.currentTimeMillis() < end) {
            checkCancelled();
            try {
                Thread.sleep(Math.min(100, Math.max(1, end - System.currentTimeMillis())));
            } catch (InterruptedException e) {
                throw new CancelledException();
            }
        }
        checkCancelled();
    }

    private static long parseLong(String s) {
        if (s == null) return -1;
        try {
            return Long.parseLong(s.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** The partial file being written, with progress reports in absolute bytes. */
    private final class Sink {
        final OutputStream out;
        final long start;
        long written;
        long speed;
        private long lastTime = System.currentTimeMillis();
        private long lastDone;

        Sink(boolean append, long start) throws IOException {
            this.out = new FileOutputStream(partFile(), append);
            this.start = start;
            this.lastDone = start;
        }

        void write(byte[] b, int n) throws IOException {
            write(b, 0, n);
        }

        void write(byte[] b, int off, int n) throws IOException {
            checkCancelled();
            out.write(b, off, n);
            written += n;
            attemptBytes += n;
            long now = System.currentTimeMillis();
            long dt = now - lastTime;
            if (dt >= 400) {
                long done = start + written;
                speed = ((done - lastDone) * 1000) / dt;
                lastTime = now;
                lastDone = done;
                if (listener != null) {
                    int pct = knownTotal > 0 ? (int) ((done * 100) / knownTotal) : -1;
                    listener.onProgress(done, knownTotal, pct, speed);
                }
            }
        }

        void close() {
            try {
                out.close();
            } catch (Exception ignored) {}
        }
    }

    /** Copies the body; {@code length} >= 0 stops after that many bytes. */
    private void copy(InputStream in, Sink sink, long length) throws IOException {
        byte[] buffer = new byte[16384];
        while (length < 0 || sink.written < length) {
            int want = length < 0 ? buffer.length : (int) Math.min(buffer.length, length - sink.written);
            int n = in.read(buffer, 0, want);
            if (n == -1) break;
            sink.write(buffer, n);
        }
        checkCancelled();
    }

    private void copyChunked(InputStream in, Sink sink) throws IOException {
        byte[] buffer = new byte[16384];
        while (true) {
            checkCancelled();
            String chunkHeader = readLine(in);
            if (chunkHeader == null) {
                throw new EOFException("Download incomplete: chunked body ended without its final chunk");
            }
            chunkHeader = chunkHeader.trim();
            if (chunkHeader.isEmpty()) continue;
            int semi = chunkHeader.indexOf(';');
            if (semi > 0) chunkHeader = chunkHeader.substring(0, semi).trim();
            int chunkSize;
            try {
                chunkSize = Integer.parseInt(chunkHeader, 16);
            } catch (NumberFormatException e) {
                throw new IOException("Invalid chunk size: " + chunkHeader);
            }
            if (chunkSize < 0) throw new IOException("Invalid chunk size: " + chunkHeader);
            if (chunkSize == 0) {
                readLine(in); // trailing empty line
                return;
            }
            int rem = chunkSize;
            while (rem > 0) {
                int n = in.read(buffer, 0, Math.min(rem, buffer.length));
                if (n == -1) throw new EOFException("Premature EOF in chunked body");
                sink.write(buffer, n);
                rem -= n;
            }
            readLine(in); // chunk CRLF
        }
    }

    public static boolean isSslError(Throwable t) {
        while (t != null) {
            if (t instanceof javax.net.ssl.SSLException) return true;
            String msg = t.getMessage();
            if (msg != null) {
                String lower = msg.toLowerCase(Locale.US);
                if (lower.contains("ssl") || lower.contains("handshake") || lower.contains("protocol")
                        || lower.contains("cert") || lower.contains("alert")) {
                    return true;
                }
            }
            t = t.getCause();
        }
        return false;
    }

    private static void checkHead(int lines, long bytes) throws IOException {
        if (lines > MAX_HEADER_LINES) {
            throw new IOException("Too many HTTP header lines (limit: " + MAX_HEADER_LINES + ")");
        }
        if (bytes > MAX_HEAD) throw new IOException("HTTP headers larger than " + MAX_HEAD / 1024 + " KB");
    }

    /**
     * One line of a response head or a chunk-size line. A line longer than {@link #MAX_LINE} bytes is
     * refused: a server (or whoever sits in the path) cannot make the phone buffer without end.
     */
    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == '\r') continue;
            if (b == '\n') return bos.toString("US-ASCII");
            if (bos.size() >= MAX_LINE) {
                throw new IOException("HTTP header line longer than " + MAX_LINE / 1024 + " KB");
            }
            bos.write(b);
        }
        if (bos.size() == 0) return null;
        return bos.toString("US-ASCII");
    }

    public static String extractFilename(String urlStr, String contentDisposition) {
        if (contentDisposition != null) {
            Matcher m = FILENAME_PATTERN.matcher(contentDisposition);
            if (m.find()) {
                String fn = m.group(1).trim();
                if (fn.startsWith("\"") && fn.endsWith("\"")) {
                    fn = fn.substring(1, fn.length() - 1);
                }
                if (!fn.isEmpty()) {
                    return sanitizeFilename(fn);
                }
            }
        }

        try {
            URI uri = URI.create(urlStr);
            String path = uri.getPath();
            if (path != null && !path.isEmpty()) {
                int slash = path.lastIndexOf('/');
                if (slash >= 0 && slash < path.length() - 1) {
                    String fn = path.substring(slash + 1);
                    fn = URLDecoder.decode(fn, "UTF-8");
                    if (!fn.isEmpty()) {
                        return sanitizeFilename(fn);
                    }
                }
            }
        } catch (Exception ignored) {}

        return "download_" + System.currentTimeMillis() + ".apk";
    }

    /** {@code name} made safe as a local file or folder name (the rules downloads use). */
    public static String safeFileName(String name) {
        return sanitizeFilename(name);
    }

    private static String sanitizeFilename(String fn) {
        return fn.replaceAll("[\\\\/:*?\"<>|]", "_");
    }
}
