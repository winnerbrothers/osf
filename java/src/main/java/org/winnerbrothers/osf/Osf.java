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

import static org.winnerbrothers.osf.Crypto.b64u;
import static org.winnerbrothers.osf.Crypto.concat;
import static org.winnerbrothers.osf.Crypto.random;
import static org.winnerbrothers.osf.Crypto.unb64u;
import static org.winnerbrothers.osf.Crypto.utf8;

import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.winnerbrothers.osf.OsfException.Rejected;

/**
 * The simple functions. A key is text beginning with {@code osfk_}; whoever has it has full access.
 *
 * <pre>
 * String key = Osf.newKey();                          // keep it secret
 * String box = Osf.encrypt(key, "hello");             // Osf.decryptText(key, box) gives "hello"
 * String token = Osf.sign(key, "pay 100");            // Osf.verify(key, "pay 100", token) is true
 * </pre>
 *
 * Whatever is refused throws an {@link OsfException}; {@code verify} returns false. Specification: spec/OSF.md
 */
public final class Osf {
    private static final int ROUNDS = 600_000;

    private Osf() {}

    /** Creates a key as text. */
    public static String newKey() { return Key.create(); }

    /** Short identifier of a key, safe to show or log. */
    public static String fingerprint(String key) { return Key.parse(key).fingerprint(); }

    // -- tags ------------------------------------------------------------------------------------------------------

    /**
     * The basic building block: 64 hex characters that depend on the key, the time and all arguments.
     *
     * @param nonce up to 128 characters {@code A-Z a-z 0-9 _ -}
     * @param domain what the tag is for, 1 to 32 characters {@code a-z 0-9 _ -}
     * @param aad any text
     */
    public static String tag(String key, long timeMs, String nonce, String domain, String aad) {
        return Key.parse(key).tag(timeMs, nonce, domain, aad);
    }

    /** Checks a tag in constant time. */
    public static boolean verifyTag(String key, long timeMs, String nonce, String candidate, String domain, String aad) {
        return Key.parse(key).verifyTag(timeMs, nonce, candidate, domain, aad);
    }

    // -- signed data -----------------------------------------------------------------------------------------------

    public static String sign(String key, String data) { return sign(key, data, "data"); }
    public static String sign(String key, String data, String purpose) { return sign(key, utf8(data), purpose); }

    /** Authenticates data. Both sides need the same key, so it proves nothing to third parties. */
    public static String sign(String key, byte[] data, String purpose) { return Key.parse(key).sign(data, purpose); }

    public static boolean verify(String key, String data, String token) { return verify(key, data, token, "data"); }
    public static boolean verify(String key, String data, String token, String purpose) { return verify(key, utf8(data), token, purpose); }
    public static boolean verify(String key, String data, String token, String purpose, long maxAgeMs) {
        return verify(key, utf8(data), token, purpose, maxAgeMs);
    }

    /** True only if the token was made with this key for exactly this data and purpose. */
    public static boolean verify(String key, byte[] data, String token, String purpose) { return Key.parse(key).verify(data, token, purpose); }

    /** Also refuses tokens older than {@code maxAgeMs}. The same token can still be used twice: see {@link TxVerifier}. */
    public static boolean verify(String key, byte[] data, String token, String purpose, long maxAgeMs) {
        return Key.parse(key).verify(data, token, purpose, maxAgeMs);
    }

    // -- encryption ------------------------------------------------------------------------------------------------

    public static String encrypt(String key, String data) { return encrypt(key, data, ""); }
    public static String encrypt(String key, String data, String aad) { return encrypt(key, utf8(data), aad); }
    public static String encrypt(String key, byte[] data) { return encrypt(key, data, ""); }

    /**
     * Encrypts with AES-256-GCM. The result is plain ASCII, safe for a database column, JSON or a URL.
     *
     * @param aad context that must be the same when decrypting, not secret
     */
    public static String encrypt(String key, byte[] data, String aad) { return Key.parse(key).encrypt(data, aad); }

    public static byte[] decrypt(String key, String box) { return decrypt(key, box, ""); }

    /** @throws Rejected if the key is wrong or anything was altered */
    public static byte[] decrypt(String key, String box, String aad) { return Key.parse(key).decrypt(box, aad); }

    public static String decryptText(String key, String box) { return decryptText(key, box, ""); }

    /** For data that was encrypted from text. @throws Rejected also if the data is not text */
    public static String decryptText(String key, String box, String aad) { 
        byte[] b = decrypt(key, box, aad);
        try {
            return Crypto.text(b);
        } catch (IllegalArgumentException e) {
            throw new Rejected("malformed");
        }
    }

    private interface Step { void run(InputStream in, OutputStream out) throws IOException; }

    /** Encrypts a file of any size with constant memory. */
    public static void encryptFile(String key, Path source, Path target) throws IOException { file(Key.parse(key)::encryptStream, source, target); }

    /** The target appears only if the whole file is authentic. */
    public static void decryptFile(String key, Path source, Path target) throws IOException { file(Key.parse(key)::decryptStream, source, target); }

    /** Writes to a temporary file and renames it, so a failure never leaves partial output. */
    private static void file(Step step, Path source, Path target) throws IOException {
        Path tmp = Files.createTempFile(target.toAbsolutePath().getParent(), ".osf-", null);
        try {
            try (InputStream in = Files.newInputStream(source); FileOutputStream out = new FileOutputStream(tmp.toFile())) {
                step.run(in, out);
                out.getFD().sync();                              // the caller may delete the source next
            }
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    // -- password-protected keys -----------------------------------------------------------------------------------

    private static byte[] stretch(String password, byte[] salt) {
        utf8(password);                                  // refuse invalid text instead of replacing characters
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ROUNDS, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 is unavailable");
        } finally {
            spec.clearPassword();
        }
    }

    /** Protects a key with a password, for backups. Strength is the strength of the password. */
    public static String lockKey(String key, String password) {
        Key.parse(key);
        byte[] salt = random(16), iv = random(12);
        String head = "osfl." + ROUNDS + "." + b64u(salt);
        return head + "." + b64u(concat(iv, Crypto.seal(stretch(password, salt), iv, utf8(key), utf8(head))));
    }

    /** @throws Rejected if the password is wrong or anything was altered */
    public static String unlockKey(String locked, String password) {
        String[] p = locked == null ? new String[0] : locked.split("\\.", -1);
        if (p.length != 4 || !p[0].equals("osfl") || !p[1].equals(String.valueOf(ROUNDS))) throw new Rejected("malformed");
        byte[] salt = unb64u(p[2]), raw = unb64u(p[3]);
        if (salt.length != 16 || raw.length < 28) throw new Rejected("malformed");
        return new String(Crypto.open(stretch(password, salt), Arrays.copyOf(raw, 12), raw, 12,
            utf8("osfl." + p[1] + "." + p[2]), "wrong password or altered data"), StandardCharsets.UTF_8);
    }

    // -- transactions ----------------------------------------------------------------------------------------------

    /**
     * One text per transaction, whatever the order of its members.
     *
     * @param tx Map with String names, List, Object[], String, Boolean, null and whole numbers up to 2^53 - 1
     */
    public static String canonicalTx(Object tx) { return Json.canonical(tx); }

    /** Signs a transaction. Check it with {@link TxVerifier}. */
    public static String signTx(String key, Object tx) { return sign(key, canonicalTx(tx), "tx"); }
}
