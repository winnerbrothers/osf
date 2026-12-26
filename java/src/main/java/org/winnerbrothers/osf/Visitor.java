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

import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import org.winnerbrothers.osf.OsfException.Rejected;

/**
 * The recipient's side of a {@link StoragePlanet}: reads a packed file, one meeting per viewing.
 *
 * <pre>
 * Visitor v = Visitor.open(Path.of("film.osf"));
 * Meeting m = v.meeting(key, "ET", "owner");
 * byte[] data = v.read(m, 0, reply);                  // reply: the owner's answer to v.ask(m, 0)
 * </pre>
 *
 * For one thread at a time.
 */
public final class Visitor implements Closeable {
    private static final int HEAD = StoragePlanet.MAGIC.length + 16, SEALED = StoragePlanet.PIECE + 16;
    private final SeekableByteChannel file;
    private final byte[] id;
    private final long pieces;

    public Visitor(SeekableByteChannel file) throws IOException {
        this.file = file;
        byte[] head = read(0, HEAD);
        if (head.length != HEAD || !Arrays.equals(head, 0, HEAD - 16, StoragePlanet.MAGIC, 0, HEAD - 16)) throw new Rejected("not a storage planet");
        id = Arrays.copyOfRange(head, HEAD - 16, HEAD);
        pieces = Math.max(1, (file.size() - HEAD + SEALED - 1) / SEALED);
    }

    public static Visitor open(Path packed) throws IOException {
        SeekableByteChannel f = Files.newByteChannel(packed);
        try {
            return new Visitor(f);
        } catch (IOException | RuntimeException e) {
            f.close();
            throw e;
        }
    }

    /** Public name of the planet the file belongs to. */
    public byte[] id() { return id.clone(); }
    /** Number of pieces in the file. Every piece but the last has 1 MiB of data. */
    public long pieces() { return pieces; }

    /** The recipient's side of a meeting with the owner. */
    public Meeting meeting(String key, String me, String owner) { return meeting(key, me, owner, new Meeting.Options()); }
    public Meeting meeting(String key, String me, String owner, Meeting.Options options) { return Meeting.request(key, me, owner, StoragePlanet.ACT, id, options); }

    /** Message that asks for piece {@code i}, counted from 0. */
    public byte[] ask(Meeting m, long i) { return m.say(Crypto.be64(check(i))); }

    /**
     * Data of piece {@code i}, given the owner's reply to {@link #ask}.
     *
     * @throws Rejected if the planet is gone, the key is wrong, or the file was altered or cut
     */
    public byte[] read(Meeting m, long i, byte[] reply) throws IOException {
        check(i);
        byte[] k = m.hear(reply);
        if (k.length != 32) throw new Rejected("the planet is gone");
        return Crypto.open(k, new byte[12], read(HEAD + i * SEALED, SEALED), 0, StoragePlanet.aad(id, i, i == pieces - 1), "wrong key, altered or truncated file");
    }

    @Override public void close() throws IOException { file.close(); }

    private long check(long i) {
        if (i < 0 || i >= pieces) throw new IllegalArgumentException("no such piece");
        return i;
    }

    private byte[] read(long at, int most) throws IOException {
        ByteBuffer b = ByteBuffer.allocate(most);
        file.position(at);
        while (b.hasRemaining() && file.read(b) >= 0) { }
        return Arrays.copyOf(b.array(), b.position());
    }
}
