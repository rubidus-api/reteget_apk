package org.reteget.core;

import java.io.IOException;

/**
 * An HTTP 401 challenge when no credentials were given in the URL and none are cached in memory
 * for the origin yet (or cached credentials were rejected). The user's answer lives only in
 * memory for the current run of the app ({@link HttpAuth#putSessionCredentials}).
 */
public final class HttpAuthQuestion extends IOException implements UserQuestion {

    public static final String KIND = "httpauth";

    public final String origin;
    public final String realm;
    public final boolean basicOnly;
    public final boolean failed;

    public HttpAuthQuestion(String origin, String realm, boolean basicOnly, boolean failed) {
        super(failed
                ? "Authentication failed (HTTP 401): " + origin + " rejected the user name and password"
                : "HTTP 401: " + origin + " needs a user name and password");
        this.origin = origin;
        this.realm = realm == null ? "" : realm.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
        this.basicOnly = basicOnly;
        this.failed = failed;
    }

    public String token() {
        return KIND + "\t" + origin + "\t" + (basicOnly ? "1" : "0") + "\t" + (failed ? "1" : "0") + "\t" + realm;
    }

    /** The question a token stands for, or null when it is not one. */
    public static HttpAuthQuestion fromToken(String token) {
        if (token == null) return null;
        String[] f = token.split("\t", -1);
        if (f.length != 5 || !KIND.equals(f[0])) return null;
        if (f[1].length() == 0) return null;
        if ((!"0".equals(f[2]) && !"1".equals(f[2])) || (!"0".equals(f[3]) && !"1".equals(f[3]))) return null;
        return new HttpAuthQuestion(f[1], f[4], "1".equals(f[2]), "1".equals(f[3]));
    }
}
