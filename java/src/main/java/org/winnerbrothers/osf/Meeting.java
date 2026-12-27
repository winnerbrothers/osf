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
import static org.winnerbrothers.osf.Crypto.mono;
import static org.winnerbrothers.osf.Crypto.utf8;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import org.winnerbrothers.osf.OsfException.Rejected;

/**
 * Two planets made for one act and forgotten when the act is done.
 *
 * <pre>
 * Meeting door = Meeting.accept(key, "door", "phone", Set.of("open")), phone = Meeting.request(key, "phone", "door", "open");
 * byte[] m = phone.start();                           // send it; give every message received to step()
 * byte[] reply = door.step(m);                        // send the reply unless it is null
 * </pre>
 *
 * A meeting ends with {@link #finish()} on either side, {@link #end()}, a failed handshake, an act that is not allowed, when
 * nothing valid has arrived from the peer for the idle limit, or when its active time has passed. Once the planets have met,
 * forged, damaged, replayed or stale messages are refused and do not end it. Safe for use by several threads.
 */
public final class Meeting {
    private static final int DATA = 0, ACT = 1, FINAL = 2;                 // frame types

    /** Settings; every one has a default. */
    public static final class Options {
        private final Link.Options link = new Link.Options();
        private double idleMs = 60_000;
        private boolean deltaGiven;

        /** Oldest message accepted. Default 2000; in {@link LoginServer#meet} that of the server. */
        public Options deltaMs(long v) { link.deltaMs(v); deltaGiven = true; return this; }
        /** Longest life of the meeting. Default one hour. */
        public Options activeMs(long v) { link.activeMs(v); return this; }
        /** Refuse when the round trip is longer, which limits how far away a relay can be. Default: no limit. */
        public Options maxRttMs(double v) { link.maxRttMs(v); return this; }
        /** End when nothing valid has arrived for this long. Default 60000; {@code Double.POSITIVE_INFINITY}: no limit. */
        public Options idleMs(double v) { idleMs = v; return this; }

        /** These options, with this value if none was given. */
        Options orDeltaMs(long v) {
            if (deltaGiven) return this;
            Options o = new Options().deltaMs(v).activeMs(link.activeMs).idleMs(idleMs);
            o.link.maxRttMs = link.maxRttMs;
            return o;
        }
    }

    private final Set<String> allowed;                   // null on the requesting side
    private final double idleMs;
    private Link link;                                   // null: the planets are gone
    private Channel channel;
    private final String peer;
    private String act;
    private byte[] data;
    private boolean ready = false;
    private List<String> planets;
    private double heard;                                // monotonic time of the last valid message
    String user, enrolled;                               // set by LoginServer.meet: the user and the stored key it was made with

    private Meeting(Link link, String peer, String act, byte[] data, Set<String> allowed, double idleMs) {
        this.link = link;
        this.peer = peer;
        this.act = act;
        this.data = data;
        this.allowed = allowed;
        this.idleMs = Crypto.limit(idleMs);
    }

    /** The side that wants something done. The act has a name of 1 to 64 bytes. */
    public static Meeting request(String key, String me, String peer, String act) { return request(key, me, peer, act, new byte[0]); }
    public static Meeting request(String key, String me, String peer, String act, byte[] data) { return request(key, me, peer, act, data, new Options()); }
    public static Meeting request(String key, String me, String peer, String act, byte[] data, Options options) {
        int n = utf8(act).length;
        if (n < 1 || n > 64) throw new IllegalArgumentException("an act has a name of 1 to 64 bytes");
        return new Meeting(Link.connect(key, me, peer, options.link), peer, act, data.clone(), null, options.idleMs);
    }

    /** The side that waits and permits only the acts named here. */
    public static Meeting accept(String key, String me, String peer, Collection<String> allowedActs) { return accept(key, me, peer, allowedActs, new Options()); }
    public static Meeting accept(String key, String me, String peer, Collection<String> allowedActs, Options options) {
        return new Meeting(Link.accept(key, me, peer, options.link), peer, null, new byte[0], Set.copyOf(allowedActs), options.idleMs);
    }
    static Meeting accept(Key key, String me, String peer, Collection<String> allowedActs, Options options) {
        return new Meeting(Link.accept(key, me, peer, options.link), peer, null, new byte[0], Set.copyOf(allowedActs), options.idleMs);
    }

    // -- meeting -----------------------------------------------------------------------------------------------------

    /** First message, made by the requesting side. */
    public synchronized byte[] start() { return present().hello(); }

    /**
     * Takes a message from the peer and returns the next message to send, or null when there is none; then {@link #ready()}
     * is true.
     *
     * @throws Rejected if anything is wrong. A failed handshake and an act that is not allowed end the meeting; a forged,
     *     damaged, replayed or stale message in place of the act does not
     */
    public synchronized byte[] step(byte[] message) {
        Link l = present();
        if (channel == null) return handshake(l, message);
        if (ready) throw new OsfException("the planets have met: use say() and hear()");
        Channel.Frame f = channel.openTyped(message);
        byte[] d = f.data();
        try {
            int n = d.length == 0 ? 0 : d[0] & 255;
            if (f.type() != ACT || n < 1 || n > 64 || d.length < 1 + n) throw new Rejected("malformed");
            String name = name(Arrays.copyOfRange(d, 1, 1 + n));
            if (!allowed.contains(name)) throw new Rejected("act not allowed");
            act = name;
            data = Arrays.copyOfRange(d, 1 + n, d.length);
        } catch (Rejected e) {
            end();
            throw e;
        }
        ready = true;
        heard = mono();
        return null;
    }

    private byte[] handshake(Link l, byte[] message) {
        byte[] out;
        try {
            out = l.step(message);
        } catch (Rejected e) {
            end();
            throw e;
        }
        if (l.channel() == null) return out;
        channel = l.channel();
        planets = l.planets;
        heard = mono();
        if (allowed != null) return out;
        byte[] a = utf8(act);
        out = channel.seal(concat(new byte[] {(byte) a.length}, a, data), ACT);
        ready = true;
        return out;
    }

    private static String name(byte[] b) {
        try {
            return Crypto.text(b);
        } catch (IllegalArgumentException e) {
            throw new Rejected("malformed");
        }
    }

    /** What is asked for. On the accepting side null until {@link #ready()}. */
    public synchronized String act() { return act; }

    /** Data sent with the request. On the accepting side empty until {@link #ready()}. */
    public synchronized byte[] data() { return data.clone(); }

    /** True once the planets have met and, on the accepting side, the act is allowed. Stays true after the end. */
    public synchronized boolean ready() { return ready; }

    /** Addresses of the two planets, the accepting side's first; the same on both sides. Null until they have met. */
    public synchronized List<String> planets() { return planets; }

    // -- work --------------------------------------------------------------------------------------------------------

    /** Message for the peer. */
    public byte[] say(String text) { return say(utf8(text)); }
    public synchronized byte[] say(byte[] data) { return open().seal(data, DATA); }

    /**
     * Data from the peer. After the peer's {@link #finish()} the planets are gone and {@link #alive()} is false.
     *
     * @throws Rejected if the message is refused, which does not end the meeting
     */
    public synchronized byte[] hear(byte[] message) {
        Channel.Frame f = open().openTyped(message);
        heard = mono();
        if (f.type() != DATA && f.type() != FINAL) throw new Rejected("malformed");
        if (f.type() == FINAL) end();
        return f.data();
    }

    /** Last message of the act. This side's planets are gone at once, the peer's when the message arrives. */
    public byte[] finish() { return finish(new byte[0]); }
    public byte[] finish(String text) { return finish(utf8(text)); }
    public synchronized byte[] finish(byte[] data) {
        byte[] out = open().seal(data, FINAL);
        end();
        return out;
    }

    /** Forgets both planets and the keys made for this meeting. Java cannot guarantee that no copy remains in memory. */
    public synchronized void end() {
        if (channel != null) channel.close();
        if (link != null) link.fail();
        link = null;
        channel = null;
    }

    String peer() { return peer; }

    /** True while this side has both planets: false before they have met and after the end. */
    public synchronized boolean alive() {
        if (channel != null && (channel.time() >= channel.expires() || mono() - heard > idleMs)) end();
        return channel != null;
    }

    private Link present() {
        if (channel != null) alive();                    // ends it when its time is over
        if (link == null) throw new Rejected("the planets are gone");
        return link;
    }

    private Channel open() {
        present();
        if (!ready) throw new OsfException("the planets have not met yet");
        return channel;
    }
}
