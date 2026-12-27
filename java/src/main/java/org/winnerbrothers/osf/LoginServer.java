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

import static org.winnerbrothers.osf.Crypto.hex;
import static org.winnerbrothers.osf.Crypto.isNonce;
import static org.winnerbrothers.osf.Crypto.random;
import static org.winnerbrothers.osf.Crypto.shaHex;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import org.winnerbrothers.osf.LoginClient.Answer;
import org.winnerbrothers.osf.LoginClient.Hello;
import org.winnerbrothers.osf.OsfException.AlreadyEnrolled;
import org.winnerbrothers.osf.OsfException.Rejected;

/** The server's side of the login, with sessions. Safe for use by several threads if the store is. */
public final class LoginServer {
    private static final long CHALLENGE_TTL_MS = 60_000;

    /** Second message, server to client. */
    public record Challenge(String id, String nonce, long time, String proof) {
        public String toJson() { return LoginClient.json("id", id, "nonce", nonce, "time", time, "proof", proof); }
        /** @throws Rejected if it is not such a message */
        public static Challenge fromJson(String s) {
            Map<?, ?> m = LoginClient.object(s);
            return new Challenge(LoginClient.string(m, "id"), LoginClient.string(m, "nonce"), LoginClient.millis(m), LoginClient.string(m, "proof"));
        }
    }

    private final Key master;
    private final Store store;
    private final long deltaMs;
    private final long sessionTtlMs;
    private final String site;

    /** Keeps users in memory. */
    public LoginServer(String masterKey) { this(masterKey, Store.inMemory()); }

    /** @param masterKey encrypts the user keys in the store; keep it out of the database */
    public LoginServer(String masterKey, Store store) { this(masterKey, store, 5000, 12 * 3600_000L); }

    /** @param deltaMs how long the client's answer may take
     *  @param sessionTtlMs life of a session */
    public LoginServer(String masterKey, Store store, long deltaMs, long sessionTtlMs) { this(Key.parse(masterKey), store, deltaMs, sessionTtlMs, ""); }

    private LoginServer(Key master, Store store, long deltaMs, long sessionTtlMs, String site) {
        this.master = master;
        this.store = store;
        this.deltaMs = Crypto.span(deltaMs);
        this.sessionTtlMs = Crypto.span(sessionTtlMs);
        this.site = site;
    }

    /** The same server for the address users connect to, for example https://example.com. Set it: without it, a site
     *  that relays messages between a user and this server in real time can take over the login. */
    public LoginServer withSite(String site) { return new LoginServer(master, store, deltaMs, sessionTtlMs, site); }

    /** Creates a user. Returns the key; deliver it once over HTTPS. */
    public String enroll(String user) { return enroll(user, Osf.newKey()); }

    /** @throws AlreadyEnrolled if the name is taken
     *  @throws IllegalArgumentException unless the name has 1 to 128 characters without '|' and line breaks and differs from the site */
    public String enroll(String user, String key) {
        if (!isName(user)) throw new IllegalArgumentException("a user name has 1 to 128 characters without '|' and line breaks");
        Key.parse(key);
        String box = master.encrypt(Crypto.utf8(key), "user|" + user);
        if (!store.add("user", shaHex(user), box, Store.NEVER, "")) throw new AlreadyEnrolled(user);
        return key;
    }

    private boolean isName(String user) { return user != null && Link.ID.matcher(user).matches() && !user.equals(site); }

    public boolean isEnrolled(String user) { return store.get("user", shaHex(user)) != null; }

    /** Gives an existing user a new key in one step and ends all sessions. Returns the new key.
     *  Ask for a login with the old key first; a session alone should not be enough. */
    public String replaceKey(String user) { return replaceKey(user, Osf.newKey()); }

    /** @throws IllegalArgumentException if there is no such user */
    public String replaceKey(String user, String key) {
        Key.parse(key);
        if (!isEnrolled(user)) throw new IllegalArgumentException("no such user");
        store.put("user", shaHex(user), master.encrypt(Crypto.utf8(key), "user|" + user), Store.NEVER, "");
        logoutEverywhere(user);
        return key;
    }

    public void remove(String user) {
        store.delete("user", shaHex(user));
        logoutEverywhere(user);
    }

    private Key userKey(String user) {
        return open(user, store.get("user", shaHex(user)));
    }

    private Key open(String user, String box) {
        return box == null ? null : Key.parse(Crypto.text(master.decrypt(box, "user|" + user)));
    }

    public Challenge challenge(Hello hello) { return challenge(hello.user(), hello.nonce()); }

    /** Answers the client's first message. An unknown user gets an answer that looks the same.
     *  @throws Rejected if the message is malformed */
    public Challenge challenge(String user, String clientNonce) {
        if (user == null || user.isEmpty() || user.codePointCount(0, user.length()) > 256 || !isNonce(clientNonce)) throw new Rejected("malformed");
        String u;
        try {
            u = shaHex(user);
        } catch (IllegalArgumentException e) {           // unpaired surrogates from JSON
            throw new Rejected("malformed");
        }
        store.purge();
        Key key = userKey(user);
        if (key == null) key = new Key(0, master.mac("dummy|" + user));
        String id = hex(random(16)), nonce = hex(random(32));
        long now = System.currentTimeMillis();
        store.put("chal", id, Json.canonical(List.of(user, clientNonce, nonce, now)), now + CHALLENGE_TTL_MS, "");
        return new Challenge(id, nonce, now, key.tag(now, nonce, "login-s", u + "|" + id + "|" + clientNonce + "|" + site));
    }

    /** Checks the client's answer. Returns a session token, or null if it is refused. */
    public String login(Answer a) {
        if (a == null || a.id() == null) return null;
        String rec = store.take("chal", a.id());         // single use, consumed even on failure
        if (rec == null) return null;
        List<?> r = (List<?>) Json.parse(rec);
        String user = (String) r.get(0), clientNonce = (String) r.get(1), nonce = (String) r.get(2), u = shaHex(user);
        String enrolled = store.get("user", u);
        Key key = open(user, enrolled);
        long now = System.currentTimeMillis();
        if (key == null || a.time() < (Long) r.get(3) || a.time() > now + 1000 || a.time() < now - deltaMs) return null;
        if (!key.verifyTag(a.time(), clientNonce, a.tag(), "login-c", u + "|" + a.id() + "|" + nonce + "|" + site)) return null;
        return openSession(user, enrolled);
    }

    /** @param enrolled the stored key with which the login began */
    private String openSession(String user, String enrolled) {
        String u = shaHex(user), token = hex(random(32));   // only its hash is stored
        store.put("sess", shaHex(token), user, System.currentTimeMillis() + sessionTtlMs, u);
        if (!enrolled.equals(store.get("user", u))) {    // key replaced or user removed meanwhile
            logout(token);
            return null;
        }
        return token;
    }

    // -- login by meeting --------------------------------------------------------------------------------------------

    /** Our side of a {@link Meeting} for the act {@code login}. */
    public Meeting meet(String user) { return meet(user, List.of("login")); }

    public Meeting meet(String user, Collection<String> acts) { return meet(user, acts, new Meeting.Options()); }

    /**
     * Our side of a {@link Meeting} with this user, whose program calls {@code Meeting.request(key, user, site, act)}. When it
     * is {@code ready()}, call {@link #session} for a login, or {@link #holds} before carrying out another act. A name that
     * nobody has is refused like a wrong key.
     *
     * @throws Rejected if nobody can have this name
     * @throws OsfException if this server has no site: see {@link #withSite}
     */
    public Meeting meet(String user, Collection<String> acts, Meeting.Options options) {
        if (site.isEmpty()) throw new OsfException("withSite(...) is needed: it is this server's name in a meeting");
        String u;
        try {
            if (!isName(user)) throw new Rejected("malformed");
            u = shaHex(user);
        } catch (IllegalArgumentException e) {           // unpaired surrogates from JSON
            throw new Rejected("malformed");
        }
        String enrolled = store.get("user", u);
        Key key = enrolled == null ? new Key(0, master.mac("dummy|" + user)) : open(user, enrolled);
        Meeting m = Meeting.accept(key, site, user, acts, options.orDeltaMs(deltaMs));
        m.user = user;
        m.enrolled = enrolled;
        return m;
    }

    /**
     * True while the planets of a meeting made by {@code meet} are alive and the user still has the same key. Call it for every
     * act, in the same lock or database transaction that carries the act out.
     */
    public boolean holds(Meeting m) {
        return m.ready() && m.alive() && m.enrolled != null && m.enrolled.equals(store.get("user", shaHex(m.user)));
    }

    /** Session token after a meeting for the act {@code login}, or null if it is refused. */
    public String session(Meeting m) {
        if (!holds(m) || !m.act().equals("login")) return null;
        store.purge();
        return openSession(m.user, m.enrolled);
    }

    // -- sessions ----------------------------------------------------------------------------------------------------

    /** User of a session, or null. */
    public String whoami(String token) { return isNonce(token) ? store.get("sess", shaHex(token)) : null; }

    public boolean logout(String token) { return isNonce(token) && store.delete("sess", shaHex(token)); }

    /** Ends all sessions of a user; returns how many. */
    public int logoutEverywhere(String user) { return store.deleteGroup("sess", shaHex(user)); }
}
