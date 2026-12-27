// OSF (Orbital State Function) for .NET 8+.
//
// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using X25519 = Org.BouncyCastle.Math.EC.Rfc7748.X25519;

namespace PlanetOsf;

// Device link (spec section 9), suite X25519. Peers in Python must choose suite="X25519".

/// <summary>A planet token made for one connection (patent: 플래닛 토큰).</summary>
public sealed class PlanetToken
{
    private const double Turn = 2 * Math.PI;

    private PlanetToken(string addr, long t1, ulong lon, ulong lat, ulong az, ulong wh, ulong wv) =>
        (Addr, T1, Lon, Lat, Az, Wh, Wv) = (addr, t1, lon, lat, az, wh, wv);

    public string Addr { get; }
    public long T1 { get; }
    public ulong Lon { get; }
    public ulong Lat { get; }
    public ulong Az { get; }
    public ulong Wh { get; }
    public ulong Wv { get; }

    private static string Address(long t1, ulong lon, ulong lat, ulong az) =>
        Bits.ShaHex($"OSF|addr|{t1}|{Bits.Hex(lon)}|{Bits.Hex(lat)}|{Bits.Hex(az)}");

    /// <summary>Give the stored planet a fresh random axis and express its point relative to that axis.</summary>
    /// <remarks>Floating point is fine here: only the creator computes this and then transmits the integers.</remarks>
    public static PlanetToken Create(Key key, string dev, long t1)
    {
        var p = key.Planet(dev);
        var r = RandomNumberGenerator.GetBytes(40);
        double lat = Math.Asin(Clamp(p.Lat / Math.Pow(2, 63) - 1)), lon = p.Lon / Math.Pow(2, 64) * Turn;
        double[] pt = [Math.Cos(lat) * Math.Cos(lon), Math.Cos(lat) * Math.Sin(lon), Math.Sin(lat)];
        double z = Bits.U64(r) / Math.Pow(2, 63) - 1, a = Bits.U64(r, 8) / Math.Pow(2, 64) * Turn, s = Math.Sqrt(Math.Max(0, 1 - z * z));
        double[] ax = [s * Math.Cos(a), s * Math.Sin(a), z];
        var e1 = Cross(ax, Math.Abs(z) < 0.9 ? [0, 0, 1] : [1, 0, 0]);
        var n = Math.Sqrt(Dot(e1, e1));
        e1 = [e1[0] / n, e1[1] / n, e1[2] / n];
        var e2 = Cross(ax, e1);
        ulong nlon = Phase(Math.Atan2(Dot(pt, e2), Dot(pt, e1))), nlat = Phase(Math.Asin(Clamp(Dot(pt, ax))));
        var naz = unchecked(Phase(Math.Atan2(e1[2], e2[2])) + Bits.U64(r, 32));
        return new PlanetToken(Address(t1, nlon, nlat, naz), t1, nlon, nlat, naz, Bits.U64(r, 16) | 1, Bits.U64(r, 24) | 1);
    }
    private static ulong Phase(double rad) { var f = rad / Turn; f -= Math.Floor(f); return unchecked((ulong)(f * (1L << 53)) << 11); }
    private static double Clamp(double x) => Math.Clamp(x, -1, 1);
    private static double Dot(double[] a, double[] b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
    private static double[] Cross(double[] a, double[] b) =>
        [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]];

    /// <summary>State after rotating from <see cref="T1"/> to <paramref name="t"/>.</summary>
    public (ulong Lon, ulong Lat, ulong Az) At(long t)
    {
        unchecked { var dt = (ulong)(t - T1); return (Lon + Wh * dt, Lat + Wv * dt, Az); }
    }
    public string Predict(long t)
    {
        var (lon, lat, az) = At(t);
        return Bits.ShaHex($"OSF|pred|{Addr}|{t}|{Bits.Hex(lon)}|{Bits.Hex(lat)}|{Bits.Hex(az)}");
    }
    public string Info() => $"{Addr}|{T1}|{Bits.Hex(Lon)}|{Bits.Hex(Lat)}|{Bits.Hex(Az)}|{Bits.Hex(Wh)}|{Bits.Hex(Wv)}";
    public static PlanetToken Parse(string s)
    {
        var f = s.Split('|');
        if (f.Length != 7 || !f.Skip(2).All(x => Bits.IsHex(x, 16))) throw new Rejected("malformed");
        var t1 = Bits.ParseTime(f[1]);
        var v = f.Skip(2).Select(x => Convert.ToUInt64(x, 16)).ToArray();
        if (!Bits.CtEqual(Address(t1, v[0], v[1], v[2]), f[0])) throw new Rejected("token address mismatch");
        return new PlanetToken(f[0], t1, v[0], v[1], v[2], v[3], v[4]);
    }
}

/// <summary>Established channel. Losing or reordering frames is harmless. Safe to use from several threads.</summary>
public sealed class Channel
{
    private const int Window = 1024;
    private const long MaxFrames = 1L << 32;
    private readonly object _sending = new(), _receiving = new();
    private readonly double _offset;
    private readonly HashSet<long> _seen = [];
    private byte[]? _tk, _rk;
    private PlanetToken? _tt, _rt;
    private long _seq, _hi = -1;

    internal Channel(byte[] tk, byte[] rk, PlanetToken tt, PlanetToken rt, double offset, long deltaMs, long expires, string session)
    {
        (_tk, _rk, _tt, _rt, _offset) = (tk, rk, tt, rt, offset);
        (DeltaMs, Expires, Session) = (deltaMs, expires, session);
    }

    /// <summary>How far a frame's time may be from ours.</summary>
    public long DeltaMs { get; }
    /// <summary>Link time at which the channel ends.</summary>
    public long Expires { get; }
    /// <summary>The same on both sides; safe to log.</summary>
    public string Session { get; }
    /// <summary>Link time: the accepting side's clock, Unix milliseconds.</summary>
    public long Time() => (long)(_offset + Bits.Mono());

    /// <summary>One frame from its parts (spec section 9). Applications use <see cref="Seal(ReadOnlySpan{byte}, byte)"/>.</summary>
    public static byte[] Frame(byte[] directionKey, PlanetToken token, byte type, long seq, long t, ReadOnlySpan<byte> data)
    {
        var head = Bits.Concat([1, type], Bits.Be64((ulong)seq), Bits.Be64((ulong)t));
        return Bits.Concat(head, Bits.Seal(FrameKey(directionKey, token, head, t), Iv(seq), data, head));
    }
    private static byte[] FrameKey(byte[] k, PlanetToken tok, byte[] head, long t)
    {
        var (lon, lat, az) = tok.At(t);
        return Bits.Hmac(k, Bits.Concat(head, Bits.Be64(lon), Bits.Be64(lat), Bits.Be64(az)));
    }
    private static byte[] Iv(long seq) => Bits.Concat(new byte[4], Bits.Be64((ulong)seq));

    /// <param name="data">message</param>
    /// <param name="type">free for your application; authenticated but not encrypted</param>
    public byte[] Seal(ReadOnlySpan<byte> data, byte type = 0)
    {
        lock (_sending)
        {
            var t = Time();
            if (_tk == null || t >= Expires || _seq >= MaxFrames) throw new OsfError("channel expired: make a new link");
            return Frame(_tk, _tt!, type, _seq++, t, data);
        }
    }
    public byte[] Seal(string data, byte type = 0) => Seal(Bits.Utf8(data), type);

    /// <summary>Throws <see cref="Rejected"/> with reason malformed, expired, stale, replay or forged.</summary>
    public byte[] Open(ReadOnlySpan<byte> frame) => OpenTyped(frame).Data;
    /// <summary><see cref="Open"/> for messages that are text.</summary>
    public string OpenText(ReadOnlySpan<byte> frame) => Bits.StrictText(Open(frame));
    /// <inheritdoc cref="Open"/>
    public (byte Type, byte[] Data) OpenTyped(ReadOnlySpan<byte> frame)
    {
        if (frame.Length < 34 || frame[0] != 1) throw new Rejected("malformed");
        var head = frame[..18].ToArray();
        ulong rawSeq = Bits.U64(head, 2), rawTime = Bits.U64(head, 10);
        lock (_receiving)
        {
            var now = Time();
            if (_rk == null || now >= Expires) throw new Rejected("expired");
            if (rawTime > (ulong)Bits.MaxTime || Math.Abs(now - (long)rawTime) > DeltaMs) throw new Rejected("stale");
            if (rawSeq >= (ulong)MaxFrames || (long)rawSeq <= _hi - Window || _seen.Contains((long)rawSeq)) throw new Rejected("replay");
            long seq = (long)rawSeq, t = (long)rawTime;
            var data = Bits.Unseal(FrameKey(_rk, _rt!, head, t), Iv(seq), frame[18..], head, "forged");
            _seen.Add(seq);                                                  // state changes only after authentication
            if (seq > _hi)
            {
                _hi = seq;
                if (_seen.Count > 2 * Window) _seen.RemoveWhere(s => s <= seq - Window);
            }
            return (head[1], data);
        }
    }

    /// <summary>Forget the keys and both planets.</summary>
    public void Close()
    {
        lock (_sending) { if (_tk != null) CryptographicOperations.ZeroMemory(_tk); (_tk, _tt) = (null, null); }
        lock (_receiving) { if (_rk != null) CryptographicOperations.ZeroMemory(_rk); (_rk, _rt) = (null, null); }
    }
}

/// <summary>
/// Handshake between two devices that share a key. The device that asks uses <see cref="Connect"/> and sends
/// <see cref="Hello"/>; then both pass every received message to <see cref="Step"/> and send what it returns,
/// until <see cref="Channel"/> is set.
/// </summary>
public sealed class Link
{
    /// <summary>Handshake secrets; wiped when the handshake ends either way.</summary>
    private sealed class Secrets
    {
        public byte[] Prk = [], HsA = [], HsB = [], Private = [], Th = [];
        public string M1 = "";
        public long Ta, PeerT;
        public double PeerM, Mono;
        public PlanetToken? T1, T2;
        public void Wipe() { foreach (var k in new[] { Prk, HsA, HsB, Private }) CryptographicOperations.ZeroMemory(k); }
    }

    private const double HandshakeMs = 30_000;
    private readonly object _gate = new();
    private readonly Key _k;
    private readonly string _me, _peer;
    private readonly bool _ini;
    private readonly long _deltaMs, _activeMs;
    private readonly double? _maxRttMs;
    private Secrets _s = new();
    private int _n;
    private bool _dead;
    private double _start;

    internal static bool ValidId(string? id) => !string.IsNullOrEmpty(id) && !id.Contains('|') && !id.Contains('\n') && Bits.IsText(id) && id.EnumerateRunes().Count() <= 128;

    private Link(Key key, string me, string peer, bool ini, long deltaMs, long activeMs, double? maxRttMs)
    {
        foreach (var id in new[] { me, peer })
            if (!ValidId(id))
                throw new ArgumentException("bad device id");
        if (me == peer) throw new ArgumentException("the two device ids must differ");
        _k = key ?? throw new InvalidKey("not an osfk_ key");
        (_me, _peer, _ini, _deltaMs, _activeMs, _maxRttMs) = (me, peer, ini, Bits.Span(deltaMs), Bits.Span(activeMs), maxRttMs is null or >= 0 and <= Bits.MaxTime ? maxRttMs : throw new ArgumentOutOfRangeException(nameof(maxRttMs), "a time has 0 to 2^53-1 milliseconds"));      // NaN would allow any
    }

    /// <summary>The side that asks for the connection.</summary>
    /// <param name="key">the shared key</param>
    /// <param name="me">name of this device</param>
    /// <param name="peer">name of the other device</param>
    /// <param name="deltaMs">how far a frame's time may be from ours</param>
    /// <param name="activeMs">how long the channel lasts</param>
    /// <param name="maxRttMs">refuse a longer round trip (possible relay); no limit if left out</param>
    public static Link Connect(Key key, string me, string peer, long deltaMs = 2000, long activeMs = 3600_000, double? maxRttMs = null) =>
        new(key, me, peer, true, deltaMs, activeMs, maxRttMs);
    /// <summary>The side that waits for a connection. Parameters as in <see cref="Connect"/>.</summary>
    public static Link Accept(Key key, string me, string peer, long deltaMs = 2000, long activeMs = 3600_000, double? maxRttMs = null) =>
        new(key, me, peer, false, deltaMs, activeMs, maxRttMs);

    /// <summary>Set when the handshake has finished.</summary>
    public Channel? Channel { get; private set; }
    /// <summary>Addresses of both planet tokens; set together with <see cref="Channel"/>.</summary>
    internal (string, string)? Planets { get; private set; }
    /// <summary>Shortest round trip seen in the handshake.</summary>
    public double? RttMs { get; private set; }

    /// <summary>First message, on the connecting side.</summary>
    public byte[] Hello()
    {
        lock (_gate)
        {
            if (!_ini || _n != 0) throw new OsfError("Hello() is the first call on the connecting side");
            _n = 1;
            var nb = Bits.Hex(RandomNumberGenerator.GetBytes(32));
            var tb = Bits.Now();
            _s.M1 = $"1|X25519|{_peer}|{_me}|{nb}|{tb}|{NewKeyPair()}";
            var tag = Osf.Tag(_k, tb, nb, "link1", Bits.ShaHex(_s.M1));
            _s.Mono = _start = Bits.Mono();
            return Json(_s.M1, "tag", tag);
        }
    }

    /// <summary>Takes a message from the peer; returns the one to send back, or null when there is none.</summary>
    /// <remarks>Throws <see cref="Rejected"/> on anything wrong. The link is then unusable: start a new one.</remarks>
    public byte[]? Step(ReadOnlySpan<byte> message)
    {
        var arrived = Bits.Mono();
        lock (_gate)
        {
            if (_dead) throw new Rejected("handshake already failed");
            if (_n is > 0 and < 6 && arrived - _start > HandshakeMs) { Fail(); throw new Rejected("handshake took too long"); }
            Func<string, double, byte[]?> f = (_ini, _n) switch
            {
                (false, 0) => On1, (true, 1) => On2, (false, 2) => On3, (true, 3) => On4, (false, 4) => On5, (true, 5) => On6,
                _ => throw new OsfError("unexpected message"),
            };
            try
            {
                var r = f(Bits.StrictText(message.ToArray()), arrived);
                _n = _n >= 4 ? 6 : _n + 2;
                return r;
            }
            catch (Exception e)
            {
                Fail();
                if (e is OsfError) throw;
                throw new Rejected("handshake failed");
            }
        }
    }
    /// <summary>Give up a handshake that is under way. An established channel is not affected.</summary>
    internal void Forget() { lock (_gate) Fail(); }
    private void Fail() { _dead = true; _s.Wipe(); _s = new(); }

    private byte[]? On1(string msg, double arrived)
    {
        var (m1, tag, f) = Fields(msg, "tag", 7);
        if (!Osf.VerifyTag(_k, Bits.ParseTime(f[5]), f[4], tag, "link1", Bits.ShaHex(m1))) throw new Rejected("request not authentic");
        if (f[1] != "X25519" || f[2] != _me || f[3] != _peer) throw new Rejected("wrong suite or identity");
        var pub = NewKeyPair();
        // The wall clock is read once; a later clock correction cannot disturb the link.
        _s.Ta = _s.PeerT = Bits.Now();
        _s.Mono = _s.PeerM = _start = Bits.Mono();
        var m2 = $"1|{Bits.Hex(RandomNumberGenerator.GetBytes(32))}|{_s.Ta}|{pub}";
        Keys(m1, m2, f[6]);
        _s.T1 = PlanetToken.Create(_k, _me, _s.Ta);                          // claim 9 (a)
        return Json(m2, "box", SealText(_s.HsA, 2, _s.T1.Info()));
    }
    private byte[]? On2(string msg, double arrived)
    {
        var rtt = arrived - _s.Mono;
        var (m2, box, f) = Fields(msg, "box", 4);
        Keys(_s.M1, m2, f[3]);
        _s.T1 = PlanetToken.Parse(OpenText(_s.HsA, 2, box));
        if (_s.T1.T1 != Bits.ParseTime(f[2])) throw new Rejected("malformed");
        Sample(rtt, _s.T1.T1);
        var t2 = _s.T1.T1 + (long)(Bits.Mono() - arrived);                   // never ahead of the peer's clock
        var r = Bits.Utf8(SealText(_s.HsB, 3, $"{t2}|{_s.T1.Predict(t2)}"));     // claim 9 (b)
        _s.Mono = Bits.Mono();
        return r;
    }
    private byte[]? On3(string msg, double arrived)
    {
        var rtt = arrived - _s.Mono;
        Check(OpenText(_s.HsB, 3, msg), _s.T1!, _s.Ta + rtt + 50);
        Sample(rtt);
        _s.Mono = Bits.Mono();
        return Bits.Utf8(SealText(_s.HsA, 4, $"connect|{LinkTime()}"));
    }
    private byte[]? On4(string msg, double arrived)
    {
        var rtt = arrived - _s.Mono;
        var f = OpenText(_s.HsA, 4, msg).Split('|');
        if (f.Length != 2 || f[0] != "connect") throw new Rejected("malformed");
        Sample(rtt, Bits.ParseTime(f[1]));
        RelayCheck();
        _s.T2 = PlanetToken.Create(_k, _me, LinkTime());                     // claim 9 (c)
        return Bits.Utf8(SealText(_s.HsB, 5, _s.T2.Info()));
    }
    private byte[]? On5(string msg, double arrived)
    {
        var rtt = arrived - _s.Mono;
        _s.T2 = PlanetToken.Parse(OpenText(_s.HsB, 5, msg));
        Sample(rtt);
        RelayCheck();
        var t2 = Math.Max(_s.T2.T1, LinkTime());
        var r = Bits.Utf8(SealText(_s.HsA, 6, $"{t2}|{_s.T2.Predict(t2)}"));
        Finish();
        return r;
    }
    private byte[]? On6(string msg, double arrived)
    {
        Check(OpenText(_s.HsA, 6, msg), _s.T2!, LinkTime() + RttMs!.Value + 50);
        Finish();
        return null;
    }

    private static void Check(string m, PlanetToken tok, double latest)
    {
        var f = m.Split('|');
        var t = Bits.ParseTime(f[0]);
        if (f.Length != 2 || t < tok.T1 || t > latest || !Bits.CtEqual(tok.Predict(t), f[1])) throw new Rejected("prediction does not match");
    }
    private long LinkTime() => (long)(_s.PeerT + Bits.Mono() - _s.PeerM);
    /// <summary>Keep the shortest of two round trips: its midpoint estimate is wrong by at most rtt/2.</summary>
    private void Sample(double rtt, long? peerT = null)
    {
        if (RttMs <= rtt) return;
        RttMs = rtt;
        if (peerT is { } t) (_s.PeerT, _s.PeerM) = (t, _s.Mono + rtt / 2);
    }
    private void RelayCheck() { if (RttMs > _maxRttMs) throw new Rejected("round trip too long (possible relay)"); }

    private static byte[] Json(string m, string name, string value) =>
        Bits.Utf8($"{{\"m\":{Bits.Quote(m)},\"{name}\":{Bits.Quote(value)}}}");
    private static (string M, string Second, string[] Fields) Fields(string msg, string second, int n)
    {
        using var d = JsonDocument.Parse(msg);
        if (d.RootElement.ValueKind != JsonValueKind.Object) throw new Rejected("malformed");
        string Text(string name) => d.RootElement.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString()! : throw new Rejected("malformed");
        string m = Text("m"), s = Text(second);
        var f = m.Split('|');
        return f.Length == n && f[0] == "1" && Bits.IsNonce(f[^1]) ? (m, s, f) : throw new Rejected("malformed");
    }

    /// <summary>Makes our ephemeral private key and returns the public one as hex.</summary>
    private string NewKeyPair()
    {
        var pub = new byte[X25519.PointSize];
        _s.Private = RandomNumberGenerator.GetBytes(X25519.ScalarSize);
        X25519.ScalarMultBase(_s.Private, 0, pub, 0);
        return Bits.Hex(pub);
    }
    private void Keys(string m1, string m2, string peerPublic)
    {
        var ss = new byte[X25519.PointSize];
        var good = X25519.CalculateAgreement(_s.Private, 0, Bits.FromHex(peerPublic), 0, ss, 0);
        CryptographicOperations.ZeroMemory(_s.Private);
        if (!good) throw new Rejected("malformed");                          // all-zero secret: the peer sent a low-order point
        _s.Th = Bits.Sha(Bits.Utf8($"{m1}\n{m2}"));
        _s.Prk = Bits.Hmac(_k.Mac($"OSF|link|{Bits.Hex(_s.Th)}"), ss);
        CryptographicOperations.ZeroMemory(ss);
        _s.HsA = Expand("osf hs a>b", _s.Th);
        _s.HsB = Expand("osf hs b>a", _s.Th);
    }
    private byte[] Expand(string label, byte[] th) => Bits.Hmac(_s.Prk, Bits.Concat(Bits.Utf8(label), th, [1]));
    private static byte[] Iv(byte n) { var iv = new byte[12]; iv[11] = n; return iv; }
    private string SealText(byte[] k, byte n, string s) => Bits.Hex(Bits.Seal(k, Iv(n), Bits.Utf8(s), _s.Th));
    private string OpenText(byte[] k, byte n, string hex) => Bits.StrictText(Bits.Unseal(k, Iv(n), Bits.FromHex(hex), _s.Th, "handshake failed"));

    private void Finish()
    {
        PlanetToken t1 = _s.T1!, t2 = _s.T2!;
        var th = Bits.Sha(Bits.Concat(_s.Th, Bits.Sha(Bits.Utf8(t1.Info())), Bits.Sha(Bits.Utf8(t2.Info()))));
        byte[] ka = Expand("osf ch a>b", th), kb = Expand("osf ch b>a", th);
        var expires = Math.Min(t1.T1, t2.T1) + _activeMs;
        var id = Bits.Hex(th)[..16];
        Planets = (t1.Addr, t2.Addr);
        var offset = _s.PeerT - _s.PeerM;                                    // a pause here cannot shift the clock
        Channel = _ini ? new Channel(kb, ka, t2, t1, offset, _deltaMs, expires, id)
            : new Channel(ka, kb, t1, t2, offset, _deltaMs, expires, id);
        _s.Wipe();
        _s = new();
    }
}
