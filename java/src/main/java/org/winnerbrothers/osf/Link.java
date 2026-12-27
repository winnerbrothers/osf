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

import static org.winnerbrothers.osf.Crypto.concat;
import static org.winnerbrothers.osf.Crypto.hex;
import static org.winnerbrothers.osf.Crypto.hmac;
import static org.winnerbrothers.osf.Crypto.isNonce;
import static org.winnerbrothers.osf.Crypto.mono;
import static org.winnerbrothers.osf.Crypto.random;
import static org.winnerbrothers.osf.Crypto.sha256;
import static org.winnerbrothers.osf.Crypto.shaHex;
import static org.winnerbrothers.osf.Crypto.utf8;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import javax.crypto.KeyAgreement;
import org.winnerbrothers.osf.OsfException.Rejected;

/**
 * Handshake of six messages that makes a {@link Channel} between two devices holding the same key. Suite X25519; a peer
 * in Python must choose {@code suite="X25519"}.
 *
 * <pre>
 * Link drone = Link.connect(key, "drone-7", "ground"), ground = Link.accept(key, "ground", "drone-7");
 * byte[] m = drone.hello();                           // send it; give every message received to step()
 * byte[] reply = ground.step(m);                      // send the reply unless it is null
 * </pre>
 *
 * A side is finished when {@link #channel()} is not null.
 */
public final class Link {
    private static final double HANDSHAKE_MS = 30_000;
    static final Pattern ID = Pattern.compile("[^|\n]{1,128}");
    /** Standard encoding of an X25519 public key without its last 32 bytes, which are the key itself (RFC 8410). */
    private static final byte[] X509 = Crypto.unhex("302a300506032b656e032100");

    /** Settings; every one has a default. */
    public static final class Options {
        long deltaMs = 2000, activeMs = 3600_000;
        double maxRttMs = Double.POSITIVE_INFINITY;

        /** Oldest frame accepted. Default 2000. */
        public Options deltaMs(long v) { deltaMs = v; return this; }
        /** Life of the channel. Default one hour. */
        public Options activeMs(long v) { activeMs = v; return this; }
        /** Refuse when the round trip is longer, which limits how far away a relay can be. Default: no limit. */
        public Options maxRttMs(double v) { maxRttMs = v; return this; }
    }

    private final Key key;
    private final String me, peer;
    private final boolean initiator;
    private final long deltaMs, activeMs;
    private final double maxRttMs;
    private int step = 0;
    private boolean dead = false;
    private Channel channel;
    List<String> planets;                                // addresses of both tokens, known when the channel is
    private double rttMs = Double.POSITIVE_INFINITY;

    // Handshake state, dropped at the end. Times are milliseconds; `sent` and `start` are on the monotonic clock.
    private KeyPair pair;
    private String m1;
    private double sent, peerMono;
    double start;
    private long ta, peerTime;
    private PlanetToken token1, token2;
    byte[] th, hsA, hsB;
    private byte[] prk;

    private Link(Key key, String me, String peer, boolean initiator, Options o) {
        for (String id : new String[] {me, peer}) {
            if (id == null || !ID.matcher(id).matches()) throw new IllegalArgumentException("bad device id");
            utf8(id);
        }
        if (me.equals(peer)) throw new IllegalArgumentException("the two device ids must differ");
        this.key = key;
        this.me = me;
        this.peer = peer;
        this.initiator = initiator;
        deltaMs = Crypto.span(o.deltaMs);
        activeMs = Crypto.span(o.activeMs);
        maxRttMs = Crypto.limit(o.maxRttMs);
    }

    /** The device that asks for the connection. */
    public static Link connect(String key, String me, String peer) { return connect(key, me, peer, new Options()); }
    public static Link connect(String key, String me, String peer, Options options) { return new Link(Key.parse(key), me, peer, true, options); }

    /** The device that waits for a connection. */
    public static Link accept(String key, String me, String peer) { return accept(key, me, peer, new Options()); }
    public static Link accept(String key, String me, String peer, Options options) { return accept(Key.parse(key), me, peer, options); }
    static Link accept(Key key, String me, String peer, Options options) { return new Link(key, me, peer, false, options); }

    /** The channel, or null while the handshake is not finished. */
    public synchronized Channel channel() { return channel; }

    /** Shortest round trip measured so far in milliseconds. */
    public synchronized double rttMs() { return rttMs; }

    /** First message, made by the connecting side. */
    public synchronized byte[] hello() {
        if (!initiator || step != 0) throw new OsfException("hello() is the first call on the connecting side");
        step = 1;
        pair = newPair();
        String nb = hex(random(32));
        long tb = System.currentTimeMillis();
        m1 = "1|X25519|" + peer + "|" + me + "|" + nb + "|" + tb + "|" + publicHex(pair);
        byte[] out = utf8(LoginClient.json("m", m1, "tag", key.tag(tb, nb, "link1", shaHex(m1))));
        sent = start = mono();
        return out;
    }

    /**
     * Takes a message from the peer and returns the next message to send, or null when there is none.
     *
     * @throws Rejected if anything is wrong; then start again with a new Link
     */
    public synchronized byte[] step(byte[] message) {
        double arrived = mono();
        if (dead) throw new Rejected("handshake already failed");
        if (step != 0 && arrived - start > HANDSHAKE_MS) {
            fail();
            throw new Rejected("handshake took too long");
        }
        if (step == 6 || initiator != (step % 2 == 1)) throw new OsfException("unexpected message");
        try {
            String msg = Crypto.text(message), out = switch (step) {
                case 0 -> on1(msg);
                case 1 -> on2(msg, arrived);
                case 2 -> on3(msg, arrived);
                case 3 -> on4(msg, arrived);
                case 4 -> on5(msg, arrived);
                default -> on6(msg);
            };
            step = step >= 4 ? 6 : step + 2;
            return out == null ? null : utf8(out);
        } catch (OsfException e) {
            fail();
            throw e;
        } catch (RuntimeException e) {
            fail();
            throw new Rejected("handshake failed");
        }
    }

    /** Ends the handshake and forgets its keys. */
    synchronized void fail() {
        dead = true;
        forget();
    }

    private void forget() {
        for (byte[] k : new byte[][] {prk, hsA, hsB}) if (k != null) Arrays.fill(k, (byte) 0);
        prk = hsA = hsB = th = null;
        pair = null;
        token1 = token2 = null;
    }

    // -- messages; `claim 9` refers to WO 2025/127469 A1, see the table in the specification ------------------------

    /** Splits {"m": "1|...|public key", second: ...}; returns the fields, then m, then the second member. */
    private static String[] fields(String msg, String second, int n) {
        if (Json.parse(msg) instanceof Map<?, ?> d && d.get("m") instanceof String m && d.get(second) instanceof String s) {
            String[] f = m.split("\\|", -1);
            if (f.length == n && f[0].equals("1") && isNonce(f[n - 1])) {
                String[] r = Arrays.copyOf(f, n + 2);
                r[n] = m;
                r[n + 1] = s;
                return r;
            }
        }
        throw new Rejected("malformed");
    }

    private String on1(String msg) {
        String[] f = fields(msg, "tag", 7);
        if (!key.verifyTag(Crypto.parseTime(f[5]), f[4], f[8], "link1", shaHex(f[7]))) throw new Rejected("request not authentic");
        if (!f[1].equals("X25519") || !f[2].equals(me) || !f[3].equals(peer)) throw new Rejected("wrong suite or identity");
        KeyPair kp = newPair();
        byte[] shared = agree(kp, f[6]);
        // The wall clock is read once; a later clock correction cannot disturb the link.
        ta = peerTime = System.currentTimeMillis();
        sent = start = peerMono = mono();
        String m2 = "1|" + hex(random(32)) + "|" + ta + "|" + publicHex(kp);
        keys(f[7], m2, shared);
        token1 = PlanetToken.create(key, me, ta);                                    // claim 9 (a)
        return LoginClient.json("m", m2, "box", seal(hsA, 2, token1.info()));
    }

    private String on2(String msg, double arrived) {
        double rtt = arrived - sent;
        String[] f = fields(msg, "box", 4);
        keys(m1, f[4], agree(pair, f[3]));
        pair = null;
        token1 = PlanetToken.parse(open(hsA, 2, f[5]));
        if (token1.t1() != Crypto.parseTime(f[2])) throw new Rejected("malformed");
        sample(rtt, token1.t1());
        long t2 = token1.t1() + (long) (mono() - arrived);                           // never ahead of the peer's clock
        String out = seal(hsB, 3, t2 + "|" + token1.predict(t2));                    // claim 9 (b)
        sent = mono();
        return out;
    }

    private String on3(String msg, double arrived) {
        double rtt = arrived - sent;
        check(open(hsB, 3, msg), token1, ta + rtt + 50);
        rttMs = Math.min(rttMs, rtt);
        sent = mono();
        return seal(hsA, 4, "connect|" + linkTime());
    }

    private String on4(String msg, double arrived) {
        double rtt = arrived - sent;
        String[] f = open(hsA, 4, msg).split("\\|", -1);
        if (f.length != 2 || !f[0].equals("connect")) throw new Rejected("malformed");
        sample(rtt, Crypto.parseTime(f[1]));
        relayCheck();
        token2 = PlanetToken.create(key, me, linkTime());                            // claim 9 (c)
        return seal(hsB, 5, token2.info());
    }

    private String on5(String msg, double arrived) {
        double rtt = arrived - sent;
        token2 = PlanetToken.parse(open(hsB, 5, msg));
        rttMs = Math.min(rttMs, rtt);
        relayCheck();
        long t2 = Math.max(token2.t1(), linkTime());
        String out = seal(hsA, 6, t2 + "|" + token2.predict(t2));
        finish();
        return out;
    }

    private String on6(String msg) {
        check(open(hsA, 6, msg), token2, linkTime() + rttMs + 50);
        finish();
        return null;
    }

    private static void check(String m, PlanetToken tok, double latest) {
        String[] f = m.split("\\|", -1);
        long t = Crypto.parseTime(f[0]);
        if (f.length != 2 || t < tok.t1() || t > latest || !Crypto.same(tok.predict(t), f[1])) throw new Rejected("prediction does not match");
    }

    private long linkTime() { return (long) Math.floor(peerTime + mono() - peerMono); }

    /** Keeps the shorter of two round trips: its midpoint estimate of the peer's clock is wrong by at most rtt/2. */
    private void sample(double rtt, long time) {
        if (rtt >= rttMs) return;
        rttMs = rtt;
        peerTime = time;
        peerMono = sent + rtt / 2;
    }

    private void relayCheck() { if (rttMs > maxRttMs) throw new Rejected("round trip too long (possible relay)"); }

    // -- keys --------------------------------------------------------------------------------------------------------

    private static KeyPair newPair() {
        try {
            return KeyPairGenerator.getInstance("X25519").generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new OsfException("X25519 is unavailable in this Java runtime");
        }
    }

    private static String publicHex(KeyPair p) { return hex(p.getPublic().getEncoded()).substring(2 * X509.length); }

    private static byte[] agree(KeyPair mine, String peerHex) {
        try {
            PublicKey theirs = KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(concat(X509, Crypto.unhex(peerHex))));
            KeyAgreement a = KeyAgreement.getInstance("X25519");
            a.init(mine.getPrivate());
            a.doPhase(theirs, true);                     // refuses points of small order
            byte[] shared = a.generateSecret();
            int any = 0;
            for (byte b : shared) any |= b;
            if (any != 0) return shared;
        } catch (GeneralSecurityException e) {
            // refused below
        }
        throw new Rejected("malformed");
    }

    private void keys(String first, String second, byte[] shared) {
        th = sha256(utf8(first + "\n" + second));
        prk = hmac(key.mac(Key.LABEL + "|link|" + hex(th)), shared);
        hsA = expand("osf hs a>b", th);
        hsB = expand("osf hs b>a", th);
    }

    /** HKDF-Expand for 32 bytes. */
    private byte[] expand(String label, byte[] hash) { return hmac(prk, concat(utf8(label), hash, new byte[] {1})); }

    private static byte[] iv(int n) {
        byte[] iv = new byte[12];
        iv[11] = (byte) n;
        return iv;
    }

    String seal(byte[] k, int n, String s) { return hex(Crypto.seal(k, iv(n), utf8(s), th)); }
    private String open(byte[] k, int n, String s) { return Crypto.text(Crypto.open(k, iv(n), Crypto.unhex(s), 0, th, "handshake failed")); }

    private void finish() {
        byte[] h = sha256(concat(th, sha256(utf8(token1.info())), sha256(utf8(token2.info()))));
        byte[] ka = expand("osf ch a>b", h), kb = expand("osf ch b>a", h);
        long expires = Math.min(token1.t1(), token2.t1()) + activeMs;
        String id = hex(h).substring(0, 16);
        planets = List.of(token1.addr(), token2.addr());
        double offset = peerTime - peerMono;             // a pause here cannot shift the clock
        channel = initiator ? new Channel(kb, ka, token2, token1, offset, deltaMs, expires, id)
            : new Channel(ka, kb, token1, token2, offset, deltaMs, expires, id);
        forget();
    }
}
