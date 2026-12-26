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

import static org.winnerbrothers.osf.Crypto.be64;
import static org.winnerbrothers.osf.Crypto.b64u;
import static org.winnerbrothers.osf.Crypto.concat;
import static org.winnerbrothers.osf.Crypto.hex;
import static org.winnerbrothers.osf.Crypto.hmac;
import static org.winnerbrothers.osf.Crypto.random;
import static org.winnerbrothers.osf.Crypto.sha256;
import static org.winnerbrothers.osf.Crypto.u64;
import static org.winnerbrothers.osf.Crypto.unb64u;
import static org.winnerbrothers.osf.Crypto.utf8;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.winnerbrothers.osf.OsfException.InvalidKey;
import org.winnerbrothers.osf.OsfException.Rejected;

/**
 * A parsed shared secret key. {@link Osf} takes key text everywhere; a {@code Key} avoids parsing it again and does not
 * give the text back. Safe for use by several threads.
 */
public final class Key {
    static final String LABEL = "OSF";
    private static final Pattern DOMAIN = Pattern.compile("[a-z0-9_-]{1,32}");
    private static final Pattern NONCE = Pattern.compile("[A-Za-z0-9_-]{0,128}");
    private static final byte[] MAGIC = utf8("OSFFILE\n");
    private static final int CHUNK = 65536;

    final long t0;
    private final byte[] seed;
    private final Map<String, Planet> planets = new ConcurrentHashMap<>();

    /** Phases and rotation conditions; arithmetic on long is modulo 2^64 as the specification requires. */
    record Planet(long lon, long lat, long az, long wh, long wv) {}

    Key(long t0, byte[] seed) {
        if (t0 < 0 || t0 > Crypto.MAX_T || seed.length != 32) throw new InvalidKey();
        this.t0 = t0;
        this.seed = seed;
    }

    /** @param text {@code osfk_...}
     *  @throws InvalidKey if it is anything else */
    public static Key parse(String text) {
        byte[] raw = null;
        if (text != null && text.startsWith("osfk_")) {
            try {
                raw = unb64u(text.substring(5));
            } catch (Rejected e) {
                // refused below
            }
        }
        if (raw == null || raw.length != 40) throw new InvalidKey();
        return new Key(u64(raw, 0), Arrays.copyOfRange(raw, 8, 40));
    }

    static String create() { return "osfk_" + b64u(concat(be64(System.currentTimeMillis()), random(32))); }

    /** HMAC-SHA-256 under the seed: the only operation that touches the secret. */
    byte[] mac(String msg) { return hmac(seed, utf8(msg)); }

    /** Short identifier, safe to show or log. */
    public String fingerprint() { return hex(mac(LABEL + "|fingerprint")).substring(0, 16); }

    /** Shows the fingerprint, never the secret. */
    @Override public String toString() { return "osf.Key " + fingerprint(); }

    Planet planet(String dev) {
        Planet p = planets.get(dev);
        if (p == null) {
            byte[] a = mac(LABEL + "|planet|position|" + t0 + "|" + dev), r = mac(LABEL + "|planet|rotation|" + t0 + "|" + dev);
            p = new Planet(u64(a, 0), u64(a, 8), u64(a, 16), u64(r, 0) | 1, u64(r, 8) | 1);
            if (planets.size() < 64) planets.put(dev, p);
        }
        return p;
    }

    String state(long t) {
        Planet p = planet("");
        long dt = t - t0;
        return LABEL + "|state|" + t + "|" + hex(p.lon + p.wh * dt) + "|" + hex(p.lat + p.wv * dt) + "|" + hex(p.az);
    }

    byte[] stateKey(long t) { return mac(state(t)); }

    /** See {@link Osf#tag}. */
    public String tag(long timeMs, String nonce, String domain, String aad) {
        if (!DOMAIN.matcher(domain).matches() || !NONCE.matcher(nonce).matches() || timeMs < 0 || timeMs > Crypto.MAX_T) {
            throw new IllegalArgumentException("bad domain, nonce or time");
        }
        return hex(hmac(stateKey(timeMs), utf8(LABEL + "|tag|" + domain + "|" + timeMs + "|" + nonce + "|" + Objects.requireNonNull(aad))));
    }

    /** See {@link Osf#verifyTag}. */
    public boolean verifyTag(long timeMs, String nonce, String candidate, String domain, String aad) {
        if (nonce == null || candidate == null) return false;
        try {
            return Crypto.same(tag(timeMs, nonce, domain, aad), candidate);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** See {@link Osf#sign(String, byte[], String)}. */
    public String sign(byte[] data, String purpose) { return sign(data, purpose, System.currentTimeMillis()); }

    String sign(byte[] data, String purpose, long now) {
        String n = hex(random(16));
        return "osfs." + now + "." + n + "." + tag(now, n, purpose, hex(sha256(data)));
    }

    /** See {@link Osf#verify(String, byte[], String, String)}. */
    public boolean verify(byte[] data, String token, String purpose) { return verify(data, token, purpose, null, 0); }

    /** See {@link Osf#verify(String, byte[], String, String, long)}. */
    public boolean verify(byte[] data, String token, String purpose, long maxAgeMs) {
        return verify(data, token, purpose, maxAgeMs, System.currentTimeMillis());
    }

    boolean verify(byte[] data, String token, String purpose, Long maxAgeMs, long now) {
        String[] p = split(token);
        if (p.length != 4 || !p[0].equals("osfs")) return false;
        long t;
        try {
            t = Crypto.parseTime(p[1]);
        } catch (Rejected e) {
            return false;
        }
        if (maxAgeMs != null && (now - t < -1000 || now - t > maxAgeMs)) return false;
        return verifyTag(t, p[2], p[3], purpose, hex(sha256(data)));
    }

    private static String[] split(String s) { return s == null ? new String[0] : s.split("\\.", -1); }

    private byte[] dataKey(long t, String use, byte[] salt) { return hmac(stateKey(t), utf8(LABEL + "|" + use + "|" + hex(salt))); }

    /** See {@link Osf#encrypt(String, byte[], String)}. */
    public String encrypt(byte[] data, String aad) {
        long t = System.currentTimeMillis();
        byte[] salt = random(16), iv = random(12);
        String head = "osfe." + t + "." + b64u(salt);
        return head + "." + b64u(concat(iv, Crypto.seal(dataKey(t, "enc", salt), iv, data, utf8(head + "|" + Objects.requireNonNull(aad)))));
    }

    /** See {@link Osf#decrypt(String, String, String)}. */
    public byte[] decrypt(String box, String aad) {
        String[] p = split(box);
        if (p.length != 4 || !p[0].equals("osfe")) throw new Rejected("malformed");
        long t = Crypto.parseTime(p[1]);
        byte[] salt = unb64u(p[2]), raw = unb64u(p[3]);
        if (salt.length != 16 || raw.length < 28) throw new Rejected("malformed");
        return Crypto.open(dataKey(t, "enc", salt), Arrays.copyOf(raw, 12), raw, 12,
            utf8("osfe." + p[1] + "." + p[2] + "|" + Objects.requireNonNull(aad)), "wrong key or altered data");
    }

    private static byte[] chunkIv(long i, boolean last) { return concat(new byte[3], be64(i), new byte[] {(byte) (last ? 1 : 0)}); }

    /** Encrypts a stream of any size with constant memory. Does not close the streams. */
    public void encryptStream(InputStream in, OutputStream out) throws IOException {
        long t = System.currentTimeMillis();
        byte[] salt = random(16), head = concat(MAGIC, be64(t), salt), k = dataKey(t, "file", salt), cur = in.readNBytes(CHUNK);
        out.write(head);
        for (long i = 0; ; i++) {
            byte[] next = cur.length == CHUNK ? in.readNBytes(CHUNK) : new byte[0];
            out.write(Crypto.seal(k, chunkIv(i, next.length == 0), cur, head));
            if (next.length == 0) return;
            cur = next;
        }
    }

    /** Chunks are authenticated before they are written, but only a normal return proves that the data is complete. */
    public void decryptStream(InputStream in, OutputStream out) throws IOException {
        byte[] head = in.readNBytes(32);
        if (head.length != 32 || !Arrays.equals(Arrays.copyOf(head, 8), MAGIC)) throw new Rejected("not an OSF file");
        long t = u64(head, 8);
        if (t < 0 || t > Crypto.MAX_T) throw new Rejected("not an OSF file");
        byte[] k = dataKey(t, "file", Arrays.copyOfRange(head, 16, 32)), cur = in.readNBytes(CHUNK + 16);
        for (long i = 0; ; i++) {
            byte[] next = cur.length == CHUNK + 16 ? in.readNBytes(CHUNK + 16) : new byte[0];
            out.write(Crypto.open(k, chunkIv(i, next.length == 0), cur, 0, head, "wrong key, altered or truncated file"));
            if (next.length == 0) return;
            cur = next;
        }
    }
}
