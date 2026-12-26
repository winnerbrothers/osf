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
import static org.winnerbrothers.osf.Crypto.concat;
import static org.winnerbrothers.osf.Crypto.u64;

import java.util.Arrays;
import org.winnerbrothers.osf.OsfException.Rejected;

/** Established channel between two devices. Losing or reordering frames is harmless. Safe for use by several threads. */
public final class Channel implements AutoCloseable {
    private static final int WINDOW = 1024, HEAD = 18;
    private static final long MAX_FRAMES = 1L << 32;

    /** An opened frame: the type given to {@link #seal(byte[], int)} and the data. */
    public record Frame(int type, byte[] data) {}

    private byte[] sendKey, receiveKey;
    private PlanetToken sendToken, receiveToken;
    private final double offset;                         // link time minus monotonic clock
    private final long deltaMs, expires;
    private final String session;
    private long next = 0, highest = -1;
    private final long[] seen = new long[WINDOW];        // seen[seq % WINDOW] == seq: already opened

    Channel(byte[] sendKey, byte[] receiveKey, PlanetToken sendToken, PlanetToken receiveToken, double offset, long deltaMs, long expires, String session) {
        this.sendKey = sendKey;
        this.receiveKey = receiveKey;
        this.sendToken = sendToken;
        this.receiveToken = receiveToken;
        this.offset = offset;
        this.deltaMs = deltaMs;
        this.expires = expires;
        this.session = session;
        Arrays.fill(seen, -1);
    }

    /** Same on both sides, safe to show or log. */
    public String session() { return session; }

    /** Link time in milliseconds: the accepting side's clock, which both sides follow. */
    public long time() { return (long) Math.floor(offset + Crypto.mono()); }

    /** Link time at which the channel ends. */
    public long expires() { return expires; }

    private static byte[] frameKey(byte[] k, PlanetToken tok, byte[] head, long t) {
        long[] s = tok.at(t);
        return Crypto.hmac(k, concat(head, be64(s[0]), be64(s[1]), be64(s[2])));
    }

    private static byte[] iv(long seq) { return concat(new byte[4], be64(seq)); }

    static byte[] frame(byte[] k, PlanetToken tok, int type, long seq, long t, byte[] data) {
        byte[] head = concat(new byte[] {1, (byte) type}, be64(seq), be64(t));
        return concat(head, Crypto.seal(frameKey(k, tok, head, t), iv(seq), data, head));
    }

    public byte[] seal(String text) { return seal(Crypto.utf8(text), 0); }
    public byte[] seal(byte[] data) { return seal(data, 0); }

    /** @param type 0 to 255, for your own use; it is authenticated but not secret */
    public synchronized byte[] seal(byte[] data, int type) {
        if (type < 0 || type > 255) throw new IllegalArgumentException("type must be 0 to 255");
        long t = time();
        if (sendKey == null || t >= expires || next >= MAX_FRAMES) throw new OsfException("channel expired: make a new link");
        return frame(sendKey, sendToken, type, next++, t, data);
    }

    /** @throws Rejected with reason malformed, expired, stale, replay or forged */
    public byte[] open(byte[] frame) { return openTyped(frame).data(); }

    /** Like {@link #open} and also returns the type. */
    public synchronized Frame openTyped(byte[] f) {
        if (f == null || f.length < HEAD + 16 || f[0] != 1) throw new Rejected("malformed");
        f = f.clone();                                   // the caller cannot change it while we look at it
        byte[] head = Arrays.copyOf(f, HEAD);
        long seq = u64(head, 2), t = u64(head, 10), now = time();
        if (receiveKey == null || now >= expires) throw new Rejected("expired");
        if (t < 0 || t > Crypto.MAX_T || Math.abs(now - t) > deltaMs) throw new Rejected("stale");
        if (seq < 0 || seq >= MAX_FRAMES || seq <= highest - WINDOW || seen[(int) (seq % WINDOW)] == seq) throw new Rejected("replay");
        byte[] data = Crypto.open(frameKey(receiveKey, receiveToken, head, t), iv(seq), f, HEAD, head, "forged");
        seen[(int) (seq % WINDOW)] = seq;                // state changes only after authentication
        highest = Math.max(highest, seq);
        return new Frame(f[1] & 255, data);
    }

    /** Forgets the keys and both planets. Java cannot guarantee that no copy remains in memory. */
    @Override public synchronized void close() {
        if (sendKey != null) Arrays.fill(sendKey, (byte) 0);
        if (receiveKey != null) Arrays.fill(receiveKey, (byte) 0);
        sendKey = receiveKey = null;
        sendToken = receiveToken = null;
    }
}
