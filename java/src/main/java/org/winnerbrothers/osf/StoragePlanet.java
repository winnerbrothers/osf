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
import static org.winnerbrothers.osf.Crypto.utf8;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import org.winnerbrothers.osf.OsfException.Rejected;

/**
 * A planet as large as the data it carries, with a limited life (spec section 11). Its owner keeps it.
 *
 * <pre>
 * StoragePlanet planet = new StoragePlanet(size, 8 * 3600_000L, "ET");
 * planet.pack(input, output);                         // the output may be copied anywhere
 * Meeting m = planet.meeting(key, "me");              // ET asks: see {@link Visitor}
 * byte[] reply = planet.answer(m, message);
 * </pre>
 *
 * The keys of the pieces come only from the planet. When its life ends they cannot be made any more. What the recipient has
 * read before the end stays with the recipient. Safe for use by several threads.
 */
public final class StoragePlanet {
    /** The act of a meeting in which the recipient asks for the keys. */
    public static final String ACT = "osf.storage";
    static final int PIECE = 1 << 20;
    static final byte[] MAGIC = utf8("OSFSTOR\n");
    private static final byte[] LABEL = utf8("OSF|storage|");
    private static final String SAVED = "storage-planet";

    private final long size, lifeMs, born;
    private final String recipient;
    private final byte[] id;
    private byte[] seed;                                 // null: the planet is gone
    private final double end;                            // on the monotonic clock, so that setting the clock back does not add to the life
    private boolean packed;

    /** Lives from now. {@code size} is the most it can carry, in bytes. */
    public StoragePlanet(long size, long lifeMs, String recipient) {
        this(size, lifeMs, recipient, System.currentTimeMillis(), Crypto.random(16), Crypto.random(32));
        if (size < 0 || size > Crypto.MAX_T || lifeMs <= 0 || lifeMs > Crypto.MAX_T || !Link.ID.matcher(recipient).matches())
            throw new IllegalArgumentException("bad size, life or recipient");
        utf8(recipient);                                 // refuses text that is not Unicode
    }

    private StoragePlanet(long size, long lifeMs, String recipient, long born, byte[] id, byte[] seed) {
        this.size = size;
        this.lifeMs = lifeMs;
        this.recipient = recipient;
        this.born = born;
        this.id = id;
        this.seed = seed;
        this.end = Crypto.mono() + ((double) born - System.currentTimeMillis()) + lifeMs;
    }

    /** The most it can carry, in bytes. */
    public long size() { return size; }
    /** The only one who gets the keys. */
    public String recipient() { return recipient; }
    /** End of its life, in milliseconds since 1970. */
    public long endsMs() { return born + lifeMs; }
    /** Public name of the planet. It is also in the packed file. */
    public byte[] id() { return id.clone(); }
    /** Radius of a sphere with one unit of volume per byte. */
    public double radius() { return Math.cbrt(3.0 * size / (4 * Math.PI)); }

    /** False from the end of its life. A planet that has once ended stays ended. */
    public synchronized boolean alive() {
        long age = System.currentTimeMillis() - born;
        if (age < -1000 || age >= lifeMs || Crypto.mono() >= end) end();
        return seed != null;
    }

    /** Ends its life now. Delete every text made by {@link #save} as well. Java cannot guarantee that no copy remains in memory. */
    public synchronized void end() {
        if (seed != null) Arrays.fill(seed, (byte) 0);
        seed = null;
    }

    private synchronized byte[] pieceKey(byte[] index) {
        if (!alive()) throw new Rejected("the planet is gone");
        return Crypto.hmac(seed, concat(LABEL, id, index));
    }

    /**
     * Encrypts everything from {@code in} and returns the number of bytes read. A planet is loaded once.
     *
     * @throws OsfException if the data is larger than the planet, or the planet is already loaded
     */
    public long pack(InputStream in, OutputStream out) throws IOException {
        synchronized (this) {
            if (packed) throw new OsfException("the planet is already loaded");
            packed = true;
        }
        out.write(MAGIC);
        out.write(id);
        byte[] piece = in.readNBytes(PIECE);
        long n = 0;
        for (long i = 0; ; i++) {
            byte[] next = piece.length == PIECE ? in.readNBytes(PIECE) : new byte[0];
            n += piece.length;
            if (n > size) throw new OsfException("the planet is too small for this data");
            out.write(Crypto.seal(pieceKey(be64(i)), new byte[12], piece, aad(id, i, next.length == 0)));
            if (next.length == 0) return n;
            piece = next;
        }
    }

    /** The owner's side of a meeting with the recipient. When it is ready, give every message to {@link #answer}. */
    public Meeting meeting(String key, String me) { return meeting(key, me, new Meeting.Options()); }
    public Meeting meeting(String key, String me, Meeting.Options options) { return Meeting.accept(key, me, recipient, Set.of(ACT), options); }

    /**
     * The key of the piece that the recipient asked for in meeting {@code m}. When the planet has ended, the answer is the
     * last message of the meeting and carries no key.
     *
     * @throws Rejected if the message is refused, or the meeting is not one with the recipient about this planet
     */
    public byte[] answer(Meeting m, byte[] message) {
        byte[] q = m.hear(message);
        if (!ACT.equals(m.act()) || !recipient.equals(m.peer()) || !Arrays.equals(m.data(), id) || q.length != 8) {
            m.end();
            throw new Rejected("malformed");
        }
        byte[] k;
        try {
            k = pieceKey(q);
        } catch (Rejected gone) {
            return m.finish();
        }
        return m.say(k);
    }

    /** Encrypted text that {@link #load} accepts until the life ends. */
    public synchronized String save(String key) {
        if (!alive()) throw new Rejected("the planet is gone");
        // two copies could be loaded with different data under the same keys
        if (!packed) throw new OsfException("load the planet with pack() before saving it");
        return Osf.encrypt(key, Json.canonical(List.of(size, lifeMs, recipient, born, Crypto.hex(id), Crypto.hex(seed), true)), SAVED);
    }

    /** Reads what {@link #save}, here or in another language, has written. */
    public static StoragePlanet load(String key, String text) {
        List<?> f = (List<?>) Json.parse(Osf.decryptText(key, text, SAVED));
        StoragePlanet p = new StoragePlanet((Long) f.get(0), (Long) f.get(1), (String) f.get(2), (Long) f.get(3),
                Crypto.unhex((String) f.get(4)), Crypto.unhex((String) f.get(5)));
        p.packed = true;
        if (!p.alive()) throw new Rejected("the planet is gone");
        return p;
    }

    static byte[] aad(byte[] id, long i, boolean last) { return concat(id, be64(i), new byte[] {(byte) (last ? 1 : 0)}); }

    /** Storage that one owner has. Planets take part of it and give it back when they end. */
    public static final class Space {
        private final long capacity;
        private final List<StoragePlanet> planets = new java.util.ArrayList<>();

        public Space(long capacity) { this.capacity = capacity; }

        /** Bytes that no living planet has taken. */
        public synchronized long free() {
            planets.removeIf(p -> !p.alive());
            return capacity - planets.stream().mapToLong(StoragePlanet::size).sum();
        }

        /** Makes a planet in this space. */
        public synchronized StoragePlanet create(long size, long lifeMs, String recipient) {
            if (size > free()) throw new OsfException("not enough space left");
            StoragePlanet p = new StoragePlanet(size, lifeMs, recipient);
            planets.add(p);
            return p;
        }
    }
}
