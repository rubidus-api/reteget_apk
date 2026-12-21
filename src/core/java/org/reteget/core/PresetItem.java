package org.reteget.core;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * Represents a saved download preset with historical metadata (download time, file size,
 * version, filename, SHA-256 checksum, and signing certificate fingerprint).
 * Pure Java, single-dex, zero external dependencies.
 */
public class PresetItem {

    public String name;
    public String url;
    /**
     * Optional page to look for the newest download on (see {@link IndexMatcher}); then
     * {@link #url} is the pattern the addresses on that page must fit. Empty when unused.
     */
    public String index = "";
    /** sftp://: the fingerprint of the user's key to log in with; empty for password only. */
    public String sshKey = "";
    public String lastFileName;
    public long lastFileSize = -1;
    public String lastVersion;
    public long lastDownloadedAt = 0;
    public String lastSha256;
    public String lastSigFingerprint;
    public String lastAuthor;

    // Transient UI selection state
    public boolean isSelected = false;

    public PresetItem(String url) {
        this("", url);
    }

    public PresetItem(String name, String url) {
        this.name = (name != null) ? name.trim() : "";
        this.url = (url != null) ? url.trim() : "";
    }

    public PresetItem(String url, String lastFileName, long lastFileSize,
                      String lastVersion, long lastDownloadedAt,
                      String lastSha256, String lastSigFingerprint, String lastAuthor) {
        this("", url, lastFileName, lastFileSize, lastVersion, lastDownloadedAt,
                lastSha256, lastSigFingerprint, lastAuthor);
    }

    public PresetItem(String name, String url, String lastFileName, long lastFileSize,
                      String lastVersion, long lastDownloadedAt,
                      String lastSha256, String lastSigFingerprint, String lastAuthor) {
        this.name = (name != null) ? name.trim() : "";
        this.url = (url != null) ? url.trim() : "";
        this.lastFileName = lastFileName;
        this.lastFileSize = lastFileSize;
        this.lastVersion = lastVersion;
        this.lastDownloadedAt = lastDownloadedAt;
        this.lastSha256 = lastSha256;
        this.lastSigFingerprint = lastSigFingerprint;
        this.lastAuthor = lastAuthor;
    }

    public String getDisplayName() {
        if (name != null && !name.trim().isEmpty()) {
            return name.trim();
        }
        if (lastFileName != null && !lastFileName.trim().isEmpty()) {
            return lastFileName.trim();
        }
        int lastSlash = url.lastIndexOf('/');
        if (lastSlash >= 0 && lastSlash < url.length() - 1) {
            return url.substring(lastSlash + 1);
        }
        return HttpAuth.mask(url);
    }

    public boolean hasIndex() {
        return index != null && index.trim().length() > 0;
    }

    /**
     * Folder URL to open in {@code BrowseUi} for this preset, or null when the preset is not
     * meaningfully browseable (e.g. GitHub Releases API or release asset download URLs).
     */
    public String browseUrl() {
        if (hasIndex()) {
            String idx = index.trim();
            if (isBrowseableScheme(idx) && !idx.toLowerCase(Locale.US).contains("api.github.com/")) {
                String clean = stripPlaceholder(idx);
                return clean == null ? null : Listings.folderOf(clean);
            }
            return null;
        }
        String u = url == null ? "" : url.trim();
        String lower = u.toLowerCase(Locale.US);
        if (isBrowseableScheme(lower) && !(lower.contains("github.com/") && lower.contains("/releases/download/"))) {
            String clean = stripPlaceholder(u);
            return clean == null ? null : Listings.folderOf(clean);
        }
        return null;
    }

    private static boolean isBrowseableScheme(String s) {
        String l = s.toLowerCase(Locale.US);
        return l.startsWith("sftp://") || l.startsWith("ftp://") || l.startsWith("ftpes://")
                || l.startsWith("ftps://") || l.startsWith("http://") || l.startsWith("https://");
    }

    private static String stripPlaceholder(String s) {
        int brace = s.indexOf('{');
        int star = s.indexOf('*');
        int cut = -1;
        if (brace >= 0 && star >= 0) cut = Math.min(brace, star);
        else if (brace >= 0) cut = brace;
        else if (star >= 0) cut = star;
        if (cut < 0) return s;
        int scheme = s.indexOf("://");
        int minHostEnd = scheme >= 0 ? scheme + 4 : 0;
        if (cut < minHostEnd) return null;
        return s.substring(0, cut);
    }

    public boolean hasMetadata() {
        return (lastFileName != null && !lastFileName.trim().isEmpty())
                || (lastVersion != null && !lastVersion.trim().isEmpty())
                || (lastFileSize >= 0)
                || (lastDownloadedAt > 0)
                || (lastSha256 != null && !lastSha256.trim().isEmpty())
                || (lastSigFingerprint != null && !lastSigFingerprint.trim().isEmpty());
    }

    public String getFormattedDate() {
        if (lastDownloadedAt <= 0) return "";
        try {
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US);
            return sdf.format(new Date(lastDownloadedAt));
        } catch (Exception e) {
            return "";
        }
    }

    public String getFormattedSize() {
        if (lastFileSize < 0) return "";
        if (lastFileSize < 1024) return lastFileSize + " B";
        int exp = (int) (Math.log(lastFileSize) / Math.log(1024));
        char unit = "KMGTPE".charAt(exp - 1);
        return String.format(Locale.US, "%.1f %cB", lastFileSize / Math.pow(1024, exp), unit);
    }

    public String getMetadataSummary() {
        if (!hasMetadata()) {
            return "No download record yet";
        }
        StringBuilder sb = new StringBuilder();
        if (lastFileName != null && !lastFileName.trim().isEmpty()) {
            sb.append(lastFileName.trim());
        } else if (lastVersion != null && !lastVersion.trim().isEmpty()) {
            sb.append("v").append(lastVersion.trim());
        }
        if (lastFileSize >= 0) {
            if (sb.length() > 0) sb.append(" (").append(getFormattedSize()).append(")");
            else sb.append(getFormattedSize());
        }
        if (lastDownloadedAt > 0) {
            if (sb.length() > 0) sb.append(" · ");
            sb.append(getFormattedDate());
        }
        if (lastSha256 != null && lastSha256.trim().length() >= 8) {
            if (sb.length() > 0) sb.append("\n");
            String trimmed = lastSha256.trim();
            sb.append("SHA-256 ").append(trimmed.substring(0, Math.min(8, trimmed.length()))).append("…");
        }
        if (lastAuthor != null && !lastAuthor.trim().isEmpty()) {
            if (lastSha256 != null && !lastSha256.trim().isEmpty()) sb.append(" · ");
            else if (sb.length() > 0) sb.append("\n");
            sb.append("Sig: ").append(lastAuthor.trim());
        } else if (lastSigFingerprint != null && lastSigFingerprint.trim().length() >= 8) {
            if (lastSha256 != null && !lastSha256.trim().isEmpty()) sb.append(" · ");
            else if (sb.length() > 0) sb.append("\n");
            String trimmed = lastSigFingerprint.trim();
            sb.append("Sig: ").append(trimmed.substring(0, Math.min(11, trimmed.length()))).append("…");
        }
        return sb.toString();
    }

    public String toJson() {
        StringBuilder sb = new StringBuilder();
        sb.append("{");
        sb.append("\"url\":").append(escapeJson(url));
        if (name != null && !name.trim().isEmpty()) {
            sb.append(",\"name\":").append(escapeJson(name.trim()));
        }
        if (hasIndex()) {
            sb.append(",\"index\":").append(escapeJson(index.trim()));
        }
        if (sshKey != null && sshKey.length() > 0) {
            sb.append(",\"sshkey\":").append(escapeJson(sshKey));
        }
        if (lastFileName != null && !lastFileName.trim().isEmpty()) {
            sb.append(",\"filename\":").append(escapeJson(lastFileName.trim()));
        }
        if (lastFileSize >= 0) {
            sb.append(",\"size\":").append(lastFileSize);
        }
        if (lastVersion != null && !lastVersion.trim().isEmpty()) {
            sb.append(",\"version\":").append(escapeJson(lastVersion.trim()));
        }
        if (lastDownloadedAt > 0) {
            sb.append(",\"time\":").append(lastDownloadedAt);
        }
        if (lastSha256 != null && !lastSha256.trim().isEmpty()) {
            sb.append(",\"sha256\":").append(escapeJson(lastSha256.trim()));
        }
        if (lastSigFingerprint != null && !lastSigFingerprint.trim().isEmpty()) {
            sb.append(",\"sig\":").append(escapeJson(lastSigFingerprint.trim()));
        }
        if (lastAuthor != null && !lastAuthor.trim().isEmpty()) {
            sb.append(",\"author\":").append(escapeJson(lastAuthor.trim()));
        }
        sb.append("}");
        return sb.toString();
    }

    public static PresetItem fromJson(String jsonOrUrl) {
        if (jsonOrUrl == null) return null;
        String trimmed = jsonOrUrl.trim();
        if (trimmed.isEmpty()) return null;

        // Backwards compatibility with legacy plain URL strings
        if (!trimmed.startsWith("{")) {
            return new PresetItem(trimmed);
        }

        PresetItem item = new PresetItem("");
        item.url = extractJsonString(trimmed, "url");
        item.name = extractJsonString(trimmed, "name");
        if (item.name == null) item.name = "";
        item.index = extractJsonString(trimmed, "index");
        if (item.index == null) item.index = "";
        item.sshKey = extractJsonString(trimmed, "sshkey");
        if (item.sshKey == null) item.sshKey = "";
        item.lastFileName = extractJsonString(trimmed, "filename");
        item.lastVersion = extractJsonString(trimmed, "version");
        item.lastSha256 = extractJsonString(trimmed, "sha256");
        item.lastSigFingerprint = extractJsonString(trimmed, "sig");
        item.lastAuthor = extractJsonString(trimmed, "author");
        item.lastFileSize = extractJsonLong(trimmed, "size", -1);
        item.lastDownloadedAt = extractJsonLong(trimmed, "time", 0);

        if (item.url == null || item.url.trim().isEmpty()) {
            return null;
        }
        return item;
    }

    static String extractJsonString(String json, String key) {
        String pattern = "\"" + key + "\":\"";
        int idx = json.indexOf(pattern);
        if (idx == -1) {
            pattern = "\"" + key + "\": \"";
            idx = json.indexOf(pattern);
            if (idx == -1) return null;
        }
        int start = idx + pattern.length();
        StringBuilder sb = new StringBuilder();
        boolean escape = false;
        for (int i = start; i < json.length(); i++) {
            char c = json.charAt(i);
            if (escape) {
                if (c == 'n') sb.append('\n');
                else if (c == 'r') sb.append('\r');
                else if (c == 't') sb.append('\t');
                else sb.append(c);
                escape = false;
            } else if (c == '\\') {
                escape = true;
            } else if (c == '"') {
                return sb.toString();
            } else {
                sb.append(c);
            }
        }
        return null;
    }

    static long extractJsonLong(String json, String key, long def) {
        String pattern = "\"" + key + "\":";
        int idx = json.indexOf(pattern);
        if (idx == -1) {
            pattern = "\"" + key + "\": ";
            idx = json.indexOf(pattern);
            if (idx == -1) return def;
        }
        int start = idx + pattern.length();
        int end = start;
        while (end < json.length() && (Character.isDigit(json.charAt(end)) || json.charAt(end) == '-')) {
            end++;
        }
        try {
            return Long.parseLong(json.substring(start, end).trim());
        } catch (Exception e) {
            return def;
        }
    }

    static String escapeJson(String s) {
        if (s == null) return "\"\"";
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"') sb.append("\\\"");
            else if (c == '\\') sb.append("\\\\");
            else if (c == '\n') sb.append("\\n");
            else if (c == '\r') sb.append("\\r");
            else if (c == '\t') sb.append("\\t");
            else sb.append(c);
        }
        sb.append("\"");
        return sb.toString();
    }

    /** Version of the built-in preset list; raising it merges the defaults again on upgrade. */
    public static final int DEFAULTS_VERSION = 11;

    /** URL prefix shared by every built-in preset (the rete series on GitHub Releases). */
    public static final String RETE_RELEASES = "https://github.com/rubidus-api/";

    /**
     * Built-in presets: the rete series apps, as version templates on GitHub Releases, each
     * with the release list as its index page so Latest finds the newest version.
     * Metadata is that of the latest release when this list was written, so the checksum
     * and signing-key continuity checks work from the first download. ReteGet's own entry
     * carries only the signing key: a build cannot know its own checksum.
     */
    public static java.util.List<PresetItem> defaults() {
        java.util.List<PresetItem> list = new java.util.ArrayList<PresetItem>();
        list.add(rete("ReteGet", "reteget_apk",
                "reteget_apk/releases/download/v{1}/reteget-{1}.apk",
                "reteget-0.7.0.apk", -1, "0.7.0", 0L, "",
                "9F:98:92:2B:44:4F:3C:51:88:D7:F7:8C:F7:3C:4C:F8:36:0B:DB:B3:98:89:7C:3A:25:58:BF:28:DB:A6:4D:52",
                "ReteGet"));
        list.add(rete("ReteClock", "reteclock_apk",
                "reteclock_apk/releases/download/v{1}/reteclock-{1}.apk",
                "reteclock-0.66.0.apk", 739988, "0.66.0", 1796296493000L,
                "a916bef49de53fa4a035756d8d304a726db249a7162cda3598fc9a7b973ba876",
                "90:44:6B:52:80:AA:4C:E3:4B:FE:8B:33:25:2E:F6:BE:90:2C:74:4D:4F:5A:F2:03:A5:99:5A:4B:BD:4C:64:1D",
                "reteclock"));
        list.add(rete("ReteKey (Android 4.0+)", "retekey_apk",
                "retekey_apk/releases/download/v{1}/retekey-{1}-legacy.apk",
                "retekey-0.2.16-legacy.apk", 601103, "0.2.16", 1796307569000L,
                "1cdcb8065c05e79878630ea41eaaad79333443d7b25c50a939c3e12e4c6be9fb",
                "9E:DF:10:F8:08:8E:6E:EE:CE:98:31:68:7F:DE:92:DC:B7:37:C7:74:F1:D3:9E:C3:7C:59:69:05:AE:02:0C:35",
                "ReteKey"));
        list.add(rete("ReteKey (Android 9+)", "retekey_apk",
                "retekey_apk/releases/download/v{1}/retekey-{1}.apk",
                "retekey-0.2.16.apk", 766801, "0.2.16", 1796307569000L,
                "e707ac957b0c74dd6864c336866ed8a6432f45188b6ef1aa167f606494febb74",
                "9E:DF:10:F8:08:8E:6E:EE:CE:98:31:68:7F:DE:92:DC:B7:37:C7:74:F1:D3:9E:C3:7C:59:69:05:AE:02:0C:35",
                "ReteKey"));
        list.add(rete("ReteSpice", "retespice_apk",
                "retespice_apk/releases/download/v{1}/retespice-{1}.apk",
                "retespice-0.1.0.apk", 250404, "0.1.0", 1797851217000L,
                "a6f332d6e242541c79b47a70e8cb6569d089b9cbfa418a949acdb4dc83ae4269",
                "5B:22:4A:F0:6A:76:2B:E7:91:ED:4E:B5:CE:0A:83:4A:E3:ED:1D:F4:4B:A9:C7:0F:19:CC:6E:41:10:0E:98:8E",
                "ReteSpice"));
        return list;
    }

    /** GitHub's releases API lists every asset's full address; the release pages load them later. */
    static String releasesIndex(String repo) {
        return "https://api.github.com/repos/rubidus-api/" + repo + "/releases?per_page=20";
    }

    private static PresetItem rete(String name, String repo, String path, String file, long size,
                                   String version, long time, String sha256, String signer, String author) {
        PresetItem p = new PresetItem(name, RETE_RELEASES + path, file, size, version, time, sha256, signer, author);
        p.index = releasesIndex(repo);
        return p;
    }

    /**
     * Upgrades a stored preset list to the current defaults: built-in rete presets are
     * replaced by the current ones and listed first; every preset the user added is kept,
     * in its original order.
     */
    public static java.util.List<PresetItem> mergeDefaults(java.util.List<PresetItem> stored) {
        java.util.List<PresetItem> merged = defaults();
        for (PresetItem p : stored) {
            if (p == null || isBuiltIn(p) || merged.contains(p)) {
                continue;
            }
            merged.add(p);
        }
        return merged;
    }

    /** True for presets written by an earlier built-in list (GitHub rete release templates). */
    static boolean isBuiltIn(PresetItem p) {
        String u = p.url == null ? "" : p.url;
        return u.startsWith(RETE_RELEASES) && u.contains("{1}")
                && (u.contains("/reteget_apk/") || u.contains("/reteclock_apk/")
                        || u.contains("/retekey_apk/") || u.contains("/retespice_apk/"));
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        PresetItem that = (PresetItem) o;
        return url != null && url.equals(that.url);
    }

    @Override
    public int hashCode() {
        return url != null ? url.hashCode() : 0;
    }
}
