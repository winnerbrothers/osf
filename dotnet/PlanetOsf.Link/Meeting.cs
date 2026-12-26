// OSF (Orbital State Function) for .NET 8+.
//
// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

using System.Text;

namespace PlanetOsf;

/// <summary>
/// One act between two parties (spec section 10). Each side makes a planet for it; both are forgotten when the act ends.
/// The side that asks uses <see cref="Request(Key, string, string, string, ReadOnlySpan{byte}, long?, long, long, double?)"/>
/// and sends <see cref="Start"/>; then both pass every received message to <see cref="Step"/> and send what it returns,
/// until <see cref="Ready"/> is true.
/// </summary>
/// <remarks>
/// A meeting ends with <c>Finish</c> on either side, <see cref="End"/>, a failed handshake, an act that is not allowed, the idle
/// limit or the active time. The two time limits are checked at the next call. Forged, damaged, repeated or late frames are
/// refused and do not end it. After the end every call that needs the planets throws <see cref="Rejected"/>
/// "the planets are gone". Methods may be called from several threads.
/// </remarks>
public sealed class Meeting
{
    private const byte DataFrame = 0, ActFrame = 1, FinalFrame = 2;
    private readonly object _gate = new();
    private readonly HashSet<string>? _allowed;                              // null on the requesting side
    private readonly long? _idleMs;
    private Link? _link;                                                     // null after the end
    private Channel? _ch;
    private double _heard;
    internal string? User, Enrolled;                                         // set by LoginMeetings: the user and the stored key it was made with

    private Meeting(Link link, string peer, string? act, byte[] data, HashSet<string>? allowed, long? idleMs) =>
        (_link, Peer, Act, Data, _allowed, _idleMs) = (link, peer, act, data, allowed, idleMs);

    /// <summary>The side that asks for the act.</summary>
    /// <param name="key">the shared key</param>
    /// <param name="me">name of this party</param>
    /// <param name="peer">name of the other party</param>
    /// <param name="act">what is asked for: 1 to 64 bytes of UTF-8</param>
    /// <param name="data">sent together with the act</param>
    /// <param name="idleMs">end after this time without a valid frame from the peer; null for no limit</param>
    /// <param name="deltaMs">how far a frame's time may be from ours</param>
    /// <param name="activeMs">how long the meeting may last</param>
    /// <param name="maxRttMs">refuse a longer round trip (possible relay); no limit if left out</param>
    public static Meeting Request(Key key, string me, string peer, string act, ReadOnlySpan<byte> data = default,
        long? idleMs = 60_000, long deltaMs = 2000, long activeMs = 3600_000, double? maxRttMs = null)
    {
        var a = Bits.Utf8(act);
        if (a.Length is < 1 or > 64 || Encoding.UTF8.GetString(a) != act) throw new ArgumentException("an act has a name of 1 to 64 bytes");
        return new(Link.Connect(key, me, peer, deltaMs, activeMs, maxRttMs), peer, act, data.ToArray(), null, idleMs);
    }
    /// <inheritdoc cref="Request(Key, string, string, string, ReadOnlySpan{byte}, long?, long, long, double?)"/>
    public static Meeting Request(Key key, string me, string peer, string act, string data,
        long? idleMs = 60_000, long deltaMs = 2000, long activeMs = 3600_000, double? maxRttMs = null) =>
        Request(key, me, peer, act, Bits.Utf8(data), idleMs, deltaMs, activeMs, maxRttMs);

    /// <summary>The side that is asked. Other parameters as in <see cref="Request(Key, string, string, string, ReadOnlySpan{byte}, long?, long, long, double?)"/>.</summary>
    /// <param name="allowedActs">the acts this side agrees to; any other ends the meeting</param>
    public static Meeting Accept(Key key, string me, string peer, IEnumerable<string> allowedActs,
        long? idleMs = 60_000, long deltaMs = 2000, long activeMs = 3600_000, double? maxRttMs = null) =>
        new(Link.Accept(key, me, peer, deltaMs, activeMs, maxRttMs), peer, null, [], new(allowedActs, StringComparer.Ordinal), idleMs);

    internal string Peer { get; }
    /// <summary>What is asked for. On the accepting side null until <see cref="Ready"/>.</summary>
    public string? Act { get; private set; }
    /// <summary>What was sent together with the act. On the accepting side empty until <see cref="Ready"/>.</summary>
    public byte[] Data { get; private set; }
    /// <summary>The planets have met and the act is known. Stays true after the end; see <see cref="Alive"/>.</summary>
    public bool Ready { get; private set; }
    /// <summary>Addresses of the two planet tokens, the accepting side's first; the same on both sides. Null until they have met.</summary>
    public (string Accepting, string Requesting)? Planets { get; private set; }
    /// <summary>True from the end of the handshake to the end of the meeting.</summary>
    public bool Alive
    {
        get
        {
            lock (_gate)
            {
                if (_ch != null && (_ch.Time() >= _ch.Expires || Bits.Mono() - _heard > _idleMs)) End();
                return _ch != null;
            }
        }
    }

    /// <summary>First message, on the requesting side.</summary>
    public byte[] Start() { lock (_gate) return Current().Hello(); }

    /// <summary>Takes a message from the peer; returns the one to send back, or null when there is none. Then <see cref="Ready"/> is true.</summary>
    /// <remarks>Throws <see cref="Rejected"/> on anything wrong. A failed handshake or an act that is malformed or not allowed ends the meeting.</remarks>
    public byte[]? Step(ReadOnlySpan<byte> message)
    {
        lock (_gate)
        {
            var link = Current();
            if (_ch == null)
            {
                byte[]? reply;
                try { reply = link.Step(message); } catch (Rejected) { End(); throw; }
                if (link.Channel == null) return reply;
                (_ch, Planets, _heard) = (link.Channel, link.Planets, Bits.Mono());
                if (_allowed != null) return reply;
                var name = Bits.Utf8(Act!);
                reply = Seal(Bits.Concat([(byte)name.Length], name, Data), ActFrame);
                Ready = true;
                return reply;
            }
            if (Ready) throw new OsfError("the planets have met: use Say() and Hear()");
            var (type, d) = Open(message);
            try
            {
                if (type != ActFrame || d.Length == 0 || d[0] is < 1 or > 64 || d.Length < 1 + d[0]) throw new Rejected("malformed");
                var act = Bits.StrictText(d[1..(1 + d[0])]);
                if (!_allowed!.Contains(act)) throw new Rejected("act not allowed");
                (Act, Data, _heard, Ready) = (act, d[(1 + d[0])..], Bits.Mono(), true);
                return null;
            }
            catch (Rejected) { End(); throw; }
        }
    }

    /// <summary>One frame with data for the peer.</summary>
    public byte[] Say(ReadOnlySpan<byte> data) { lock (_gate) { Met(); return Seal(data, DataFrame); } }
    /// <inheritdoc cref="Say(ReadOnlySpan{byte})"/>
    public byte[] Say(string data) => Say(Bits.Utf8(data));

    /// <summary>Data from the peer. After the peer's last frame the planets are gone and <see cref="Alive"/> is false.</summary>
    /// <remarks>Throws <see cref="Rejected"/> with reason malformed, stale, replay or forged; the meeting goes on.</remarks>
    public byte[] Hear(ReadOnlySpan<byte> frame)
    {
        lock (_gate)
        {
            Met();
            var (type, data) = Open(frame);
            _heard = Bits.Mono();
            if (type is not (DataFrame or FinalFrame)) throw new Rejected("malformed");
            if (type == FinalFrame) End();
            return data;
        }
    }
    /// <summary><see cref="Hear"/> for messages that are text.</summary>
    public string HearText(ReadOnlySpan<byte> frame) => Encoding.UTF8.GetString(Hear(frame));

    /// <summary>Last frame of the act. This side's planets are gone at once, the peer's when the frame arrives.</summary>
    public byte[] Finish(ReadOnlySpan<byte> data = default)
    {
        lock (_gate)
        {
            Met();
            var last = Seal(data, FinalFrame);
            End();
            return last;
        }
    }
    /// <inheritdoc cref="Finish(ReadOnlySpan{byte})"/>
    public byte[] Finish(string data) => Finish(Bits.Utf8(data));

    /// <summary>Forget the channel keys and both planets. The peer is not told.</summary>
    public void End()
    {
        lock (_gate)
        {
            _ch?.Close();
            _link?.Forget();
            (_ch, _link) = (null, null);
        }
    }

    private Link Current()
    {
        if (_ch != null) _ = Alive;                                          // applies the time limits
        return _link ?? throw new Rejected("the planets are gone");
    }
    private void Met()
    {
        Current();
        if (!Ready) throw new OsfError("the planets have not met yet");
    }
    // The active time may pass between the check and the use of the channel: then the reason is that the planets are gone.
    private byte[] Seal(ReadOnlySpan<byte> data, byte type)
    {
        try { return _ch!.Seal(data, type); } catch (OsfError) { Current(); throw; }
    }
    private (byte Type, byte[] Data) Open(ReadOnlySpan<byte> frame)
    {
        try { return _ch!.OpenTyped(frame); } catch (Rejected) { Current(); throw; }
    }
}
