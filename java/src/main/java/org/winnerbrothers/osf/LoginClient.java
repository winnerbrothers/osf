/*
 * OSF (Orbital State Function) for Java 17+. No dependencies.
 *
 * Copyright (c) 2026 Winner Brothers Group. All rights reserved.
 * Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
 * PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
 * Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
 * requires a separate commercial license. See LICENSE-COMMERCIAL.md.
 * https://github.com/winnerbrothers/osf
 */
package org.winnerbrothers.osf;

import static org.winnerbrothers.osf.Crypto.isNonce;
import static org.winnerbrothers.osf.Crypto.shaHex;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import org.winnerbrothers.osf.OsfException.Rejected;
import org.winnerbrothers.osf.OsfException.ServerNotAuthentic;

/** The user's side of a login without passwords, in which both sides prove that they hold the key. */
public final class LoginClient {
    /** First message, client to server. */
    public record Hello(String user, String nonce) {
        public String toJson() { return json("user", user, "nonce", nonce); }
        /** @throws Rejected if it is not such a message */
        public static Hello fromJson(String s) {
            Map<?, ?> m = object(s);
            return new Hello(string(m, "user"), string(m, "nonce"));
        }
    }

    /** Third message, client to server. */
    public record Answer(String id, long time, String tag) {
        public String toJson() { return json("id", id, "time", time, "tag", tag); }
        /** @throws Rejected if it is not such a message */
        public static Answer fromJson(String s) {
            Map<?, ?> m = object(s);
            return new Answer(string(m, "id"), millis(m), string(m, "tag"));
        }
    }

    private final String user;
    private final Key key;
    private final String site;
    private String nonce;

    public LoginClient(String user, String key) { this(user, Key.parse(key)); }

    public LoginClient(String user, Key key) { this(user, key, null); }

    private LoginClient(String user, Key key, String site) {
        this.user = user;
        this.key = key;
        this.site = site;
    }

    /** The same client for the address this program is connected to, for example https://example.com.
     *  {@link #login} takes it from its URL. Never take it from the server's answer. */
    public LoginClient withSite(String site) { return new LoginClient(user, key, site); }

    public Hello start() { return start(Crypto.hex(Crypto.random(32))); }

    synchronized Hello start(String nonce) {
        this.nonce = nonce;
        return new Hello(user, nonce);
    }

    /** Verifies the server first; only then produces our own proof.
     *  @throws ServerNotAuthentic if the server does not hold this user's key */
    public Answer answer(LoginServer.Challenge c) { return answer(c, site == null ? "" : site); }

    private synchronized Answer answer(LoginServer.Challenge c, String site) {
        double arrived = Crypto.mono();
        String cn = nonce;
        nonce = null;
        if (cn == null) throw new OsfException("call start() first");
        if (c == null || c.id() == null || !isNonce(c.nonce())) throw new ServerNotAuthentic("malformed server answer");
        String u = shaHex(user);
        if (!key.verifyTag(c.time(), c.nonce(), c.proof(), "login-s", u + "|" + c.id() + "|" + cn + "|" + site)) {
            throw new ServerNotAuthentic("server proof is wrong or made for another site");
        }
        long t = c.time() + (long) (Crypto.mono() - arrived);    // server time plus our own delay: no clock needed
        return new Answer(c.id(), t, key.tag(t, cn, "login-c", u + "|" + c.id() + "|" + c.nonce() + "|" + site));
    }

    /** Whole login over HTTP: POSTs JSON to two URLs of your server and returns the body of the last response. */
    public String login(URI challengeUrl, URI loginUrl) throws IOException, InterruptedException {
        return login(HttpClient.newHttpClient(), challengeUrl, loginUrl);
    }

    /** The same with your own client, for example one with a cookie handler. */
    public String login(HttpClient http, URI challengeUrl, URI loginUrl) throws IOException, InterruptedException {
        return post(http, loginUrl, answer(LoginServer.Challenge.fromJson(post(http, challengeUrl, start().toJson())), site == null ? origin(challengeUrl) : site).toJson());
    }

    /** Scheme and host as browsers write them; the port only if it is not the default one. */
    static String origin(URI u) {
        String scheme = u.getScheme().toLowerCase(Locale.ROOT), host = u.getHost().toLowerCase(Locale.ROOT);
        boolean usual = u.getPort() < 0 || u.getPort() == (scheme.equals("https") ? 443 : 80);
        return scheme + "://" + host + (usual ? "" : ":" + u.getPort());
    }

    private static String post(HttpClient http, URI url, String body) throws IOException, InterruptedException {
        HttpRequest q = HttpRequest.newBuilder(url).timeout(Duration.ofSeconds(30)).header("content-type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        HttpResponse<String> r = http.send(q, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (r.statusCode() / 100 != 2) throw new Rejected("login refused (HTTP " + r.statusCode() + ")");
        return r.body();
    }

    // -- the three messages as JSON --------------------------------------------------------------------------------

    static String json(Object... namesAndValues) {
        Map<String, Object> m = new TreeMap<>();
        for (int i = 0; i < namesAndValues.length; i += 2) m.put((String) namesAndValues[i], namesAndValues[i + 1]);
        return Json.canonical(m);
    }

    static Map<?, ?> object(String s) {
        try {
            if (s != null && Json.parse(s) instanceof Map<?, ?> m) return m;
        } catch (IllegalArgumentException e) {
            // refused below
        }
        throw new Rejected("malformed");
    }

    static String string(Map<?, ?> m, String name) {
        if (m.get(name) instanceof String s) return s;
        throw new Rejected("malformed");
    }

    static long millis(Map<?, ?> m) {
        if (m.get("time") instanceof Long t && t >= 0 && t <= Crypto.MAX_T) return t;
        throw new Rejected("malformed");
    }
}
