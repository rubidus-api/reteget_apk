package org.reteget.core;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.net.ssl.X509TrustManager;
import org.reteget.core.tls.CertificatePolicy;
import org.reteget.core.tls.TlsException;
import org.reteget.core.tls.TlsPinException;

/**
 * Certificates the user accepted for servers whose certificates do not validate (FTPS on a NAS,
 * or a self-signed HTTPS server), one SHA-256 fingerprint per scheme://host:port. Legacy bare
 * {@code host:port} records are migrated as {@code ftps://host:port}. A server on record must
 * present exactly that certificate; only the user's explicit answer changes the record.
 */
public final class TlsPins {

    /** Persistence for the record (one string). */
    public interface Store {
        String load();

        void save(String data);
    }

    /** One recorded certificate pin. */
    public static final class Entry {
        public final String key;
        public final String fingerprint;

        public Entry(String key, String fingerprint) {
            this.key = key;
            this.fingerprint = fingerprint;
        }
    }

    private static volatile TlsPins instance = new TlsPins(null);

    /** The record downloads use; the app installs one backed by its storage at start-up. */
    public static TlsPins get() {
        return instance;
    }

    public static void set(TlsPins pins) {
        instance = pins;
    }

    private final Store store;
    private final Map<String, String> pins = new LinkedHashMap<String, String>();

    public TlsPins(Store store) {
        this.store = store;
        read(store == null ? null : store.load(), false);
    }

    public static String hostPort(String host, int port) {
        return host.toLowerCase(Locale.US) + ":" + port;
    }

    /** Scheme-qualified key; {@code ftpes} and {@code ftps} share {@code ftps://}. */
    public static String key(String scheme, String host, int port) {
        String s = scheme == null ? "ftps" : scheme.toLowerCase(Locale.US);
        if ("ftpes".equals(s) || "ftps".equals(s)) s = "ftps";
        else if ("https".equals(s)) s = "https";
        return s + "://" + hostPort(host, port);
    }

    /** Normalizes a stored or passed key; bare {@code host:port} migrates to {@code ftps://host:port}. */
    static String normalizeKey(String raw) {
        String k = raw == null ? "" : raw.trim().toLowerCase(Locale.US);
        if (k.length() == 0) return k;
        if (k.indexOf("://") < 0) return "ftps://" + k;
        if (k.startsWith("ftpes://")) return "ftps://" + k.substring("ftpes://".length());
        return k;
    }

    public synchronized String get(String serverKey) {
        return pins.get(normalizeKey(serverKey));
    }

    public synchronized List<Entry> all() {
        List<Entry> out = new ArrayList<Entry>();
        for (Map.Entry<String, String> e : pins.entrySet()) {
            out.add(new Entry(e.getKey(), e.getValue()));
        }
        return out;
    }

    /** Records the certificate the user was asked about. */
    public synchronized void trust(TlsCertQuestion confirmed) {
        pins.put(normalizeKey(confirmed.hostPort), confirmed.fingerprint);
        save();
    }

    public synchronized void remove(String serverKey) {
        pins.remove(normalizeKey(serverKey));
        save();
    }

    /** The policy for a connection to {@code serverKey}: the record when there is one, else normal validation. */
    public CertificatePolicy policyFor(String serverKey, X509TrustManager trustManager) {
        return CertificatePolicy.pinned(trustManager, get(serverKey));
    }

    /**
     * Turns a TLS failure caused by the certificate decision into the question for the user;
     * any other failure comes back unchanged.
     */
    public IOException question(String serverKey, IOException e) {
        Throwable c = e instanceof TlsException ? e.getCause() : null;
        if (!(c instanceof TlsPinException)) return e;
        TlsPinException p = (TlsPinException) c;
        String k = normalizeKey(serverKey);
        return new TlsCertQuestion(p.changed ? TlsCertQuestion.CHANGED : TlsCertQuestion.UNKNOWN, k,
                p.fingerprint, p.changed ? get(k) : null, p.reason);
    }

    /** One "scheme://host:port SHA-256" line per recorded certificate. */
    public synchronized String export() {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : pins.entrySet()) {
            sb.append(e.getKey()).append(' ').append(e.getValue()).append('\n');
        }
        return sb.toString();
    }

    /** Adds pins from {@code text} whose normalized key is not recorded yet; returns how many were added. */
    public synchronized int importMissing(String text) {
        int n = read(text, true);
        if (n > 0) save();
        return n;
    }

    private int read(String raw, boolean onlyMissing) {
        if (raw == null) return 0;
        int added = 0;
        for (String line : raw.split("\n")) {
            String[] f = line.trim().split(" ");
            if (f.length != 2 || f[1].length() != 95) continue;
            String k = normalizeKey(f[0]);
            if (k.length() == 0) continue;
            if (onlyMissing && pins.containsKey(k)) continue;
            pins.put(k, f[1]);
            added++;
        }
        return added;
    }

    private void save() {
        if (store == null) return;
        store.save(export());
    }
}
