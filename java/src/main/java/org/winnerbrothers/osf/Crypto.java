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

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.winnerbrothers.osf.OsfException.Rejected;

/** Encodings and the standard algorithms from the Java platform. */
final class Crypto {
    static final long MAX_T = (1L << 53) - 1;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final HexFormat HEX = HexFormat.of();
    private static final Pattern DEC = Pattern.compile("0|[1-9][0-9]{0,15}");
    private static final Pattern NONCE = Pattern.compile("[0-9a-f]{64}");

    private Crypto() {}

    static byte[] random(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return b;
    }

    /** Strict: getBytes() would silently turn unpaired surrogates into '?', making different texts equal. */
    static byte[] utf8(String s) {
        try {
            ByteBuffer b = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(s));
            byte[] r = new byte[b.remaining()];
            b.get(r);
            return r;
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("text is not valid Unicode");
        }
    }

    /** Strict UTF-8 decoding. */
    /** A time in milliseconds. Larger values would overflow when they are added to the clock. */
    /** The same for a limit that may be infinite. NaN would allow any. */
    static double limit(double ms) {
        if (!(ms >= 0 && (ms <= MAX_T || ms == Double.POSITIVE_INFINITY))) throw new IllegalArgumentException("a time has 0 to 2^53-1 milliseconds");
        return ms;
    }

    static long span(long ms) {
        if (ms < 0 || ms > MAX_T) throw new IllegalArgumentException("a time has 0 to 2^53-1 milliseconds");
        return ms;
    }

    static String text(byte[] b) {
        try {
            return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(b)).toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("not UTF-8");
        }
    }

    static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        ByteBuffer r = ByteBuffer.allocate(n);
        for (byte[] p : parts) r.put(p);
        return r.array();
    }

    static String hex(byte[] b) { return HEX.formatHex(b); }
    static String hex(long v) { return HEX.toHexDigits(v); }

    /** Lower case only. */
    static byte[] unhex(String s) {
        try {
            byte[] b = HEX.parseHex(s);
            if (hex(b).equals(s)) return b;
        } catch (IllegalArgumentException e) {
            // refused below
        }
        throw new Rejected("malformed");
    }

    static String b64u(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }

    /** Accepts exactly one encoding per value. */
    static byte[] unb64u(String s) {
        try {
            byte[] b = Base64.getUrlDecoder().decode(s);
            if (b64u(b).equals(s)) return b;
        } catch (IllegalArgumentException e) {
            // refused below
        }
        throw new Rejected("malformed");
    }

    static long parseTime(String s) {
        if (!DEC.matcher(s).matches()) throw new Rejected("malformed");
        long t = Long.parseLong(s);
        if (t > MAX_T) throw new Rejected("malformed");
        return t;
    }

    /** 32 bytes in lower-case hex. */
    static boolean isNonce(String s) { return s != null && NONCE.matcher(s).matches(); }

    static byte[] be64(long v) { return ByteBuffer.allocate(8).putLong(v).array(); }
    static long u64(byte[] b, int offset) { return ByteBuffer.wrap(b).getLong(offset); }

    static byte[] sha256(byte[] d) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(d);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    static String shaHex(String s) { return hex(sha256(utf8(s))); }

    static byte[] hmac(byte[] key, byte[] msg) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(msg);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 is unavailable");
        }
    }

    static byte[] seal(byte[] key, byte[] iv, byte[] data, byte[] aad) {
        try {
            return gcm(Cipher.ENCRYPT_MODE, key, iv, aad).doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-256-GCM failed");
        }
    }

    /** Decrypts {@code box} from {@code offset}; any failure is a {@link Rejected} with the given reason. */
    static byte[] open(byte[] key, byte[] iv, byte[] box, int offset, byte[] aad, String reason) {
        if (box.length - offset < 16) throw new Rejected(reason);        // Java 17 throws a ProviderException here
        try {
            return gcm(Cipher.DECRYPT_MODE, key, iv, aad).doFinal(box, offset, box.length - offset);
        } catch (GeneralSecurityException e) {
            throw new Rejected(reason);
        }
    }

    private static Cipher gcm(int mode, byte[] key, byte[] iv, byte[] aad) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        c.updateAAD(aad);
        return c;
    }

    /** Constant-time for texts of equal length. */
    static boolean same(String a, String b) {
        return a != null && b != null
            && MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    /** Monotonic clock in milliseconds. */
    static double mono() { return System.nanoTime() / 1e6; }
}
