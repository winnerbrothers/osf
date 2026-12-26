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
import static org.winnerbrothers.osf.Crypto.shaHex;
import static org.winnerbrothers.osf.Crypto.u64;
import static org.winnerbrothers.osf.Key.LABEL;

import java.util.regex.Pattern;
import org.winnerbrothers.osf.OsfException.Rejected;

/** A planet token made for one connection (patent: 플래닛 토큰). */
record PlanetToken(String addr, long t1, long lon, long lat, long az, long wh, long wv) {
    private static final double TURN = 2 * Math.PI;
    private static final Pattern HEX16 = Pattern.compile("[0-9a-f]{16}");

    static String address(long t1, long lon, long lat, long az) {
        return shaHex(LABEL + "|addr|" + t1 + "|" + hex(lon) + "|" + hex(lat) + "|" + hex(az));
    }

    /**
     * Gives the stored planet a fresh random axis and expresses its point relative to that axis. Floating point is fine
     * here: only the creator computes this and then transmits the integers.
     */
    static PlanetToken create(Key key, String dev, long t1) {
        Key.Planet p = key.planet(dev);
        byte[] r = Crypto.random(40);
        double lat = Math.asin(clamp(fraction(p.lat()) * 2 - 1)), lon = fraction(p.lon()) * TURN;
        double[] pt = {Math.cos(lat) * Math.cos(lon), Math.cos(lat) * Math.sin(lon), Math.sin(lat)};
        double z = fraction(u64(r, 0)) * 2 - 1, a = fraction(u64(r, 8)) * TURN, s = Math.sqrt(Math.max(0, 1 - z * z));
        double[] ax = {s * Math.cos(a), s * Math.sin(a), z};
        double[] e1 = cross(ax, Math.abs(z) < 0.9 ? new double[] {0, 0, 1} : new double[] {1, 0, 0});
        double n = Math.sqrt(dot(e1, e1));
        for (int i = 0; i < 3; i++) e1[i] /= n;
        double[] e2 = cross(ax, e1);
        long nlon = phase(Math.atan2(dot(pt, e2), dot(pt, e1))), nlat = phase(Math.asin(clamp(dot(pt, ax))));
        long naz = phase(Math.atan2(e1[2], e2[2])) + u64(r, 32);
        return new PlanetToken(address(t1, nlon, nlat, naz), t1, nlon, nlat, naz, u64(r, 16) | 1, u64(r, 24) | 1);
    }

    /** Unsigned value as a fraction of 2^64, always below 1. */
    private static double fraction(long v) { return (v >>> 11) * 0x1p-53; }
    private static long phase(double rad) { double f = rad / TURN; return (long) ((f - Math.floor(f)) * 0x1p53) << 11; }
    private static double clamp(double x) { return Math.max(-1, Math.min(1, x)); }
    private static double dot(double[] a, double[] b) { return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]; }
    private static double[] cross(double[] a, double[] b) {
        return new double[] {a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]};
    }

    /** Predicted longitude, latitude and azimuth after rotating from t1 to t. */
    long[] at(long t) { return new long[] {lon + wh * (t - t1), lat + wv * (t - t1), az}; }

    String predict(long t) {
        long[] s = at(t);
        return shaHex(LABEL + "|pred|" + addr + "|" + t + "|" + hex(s[0]) + "|" + hex(s[1]) + "|" + hex(s[2]));
    }

    String info() { return addr + "|" + t1 + "|" + hex(lon) + "|" + hex(lat) + "|" + hex(az) + "|" + hex(wh) + "|" + hex(wv); }

    static PlanetToken parse(String s) {
        String[] f = s.split("\\|", -1);
        if (f.length != 7) throw new Rejected("malformed");
        long[] v = new long[5];
        for (int i = 0; i < 5; i++) {
            if (!HEX16.matcher(f[i + 2]).matches()) throw new Rejected("malformed");
            v[i] = Long.parseUnsignedLong(f[i + 2], 16);
        }
        long t1 = Crypto.parseTime(f[1]);
        if (!Crypto.same(f[0], address(t1, v[0], v[1], v[2]))) throw new Rejected("token address mismatch");
        return new PlanetToken(f[0], t1, v[0], v[1], v[2], v[3], v[4]);
    }

    /** The address only: the rotation conditions stay out of logs. */
    @Override public String toString() { return "PlanetToken " + addr; }
}
