// OSF (Orbital State Function) for .NET 8+.
//
// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace PlanetOsf;

/// <summary>
/// A planet as large as the data it carries, with a limited life (spec section 11). Its owner keeps it. The data is encrypted
/// piece by piece and may be copied anywhere; the keys of the pieces come only from the planet. When its life ends they cannot
/// be made any more. What the recipient has read before the end stays with the recipient.
/// </summary>
/// <remarks>Methods may be called from several threads.</remarks>
public sealed class StoragePlanet
{
    /// <summary>The act of a meeting in which the recipient asks for the keys.</summary>
    public const string Act = "osf.storage";
    internal const int Piece = 1 << 20;
    internal static readonly byte[] Magic = "OSFSTOR\n"u8.ToArray();
    private const string Saved = "storage-planet";
    private const long Max = (1L << 53) - 1;

    private readonly object _gate = new();
    private readonly long _born, _lifeMs;
    private readonly byte[] _id;
    private byte[]? _seed;                                                   // null after the end
    private readonly double _end;                                            // on the monotonic clock, so that setting the clock back does not add to the life
    private bool _packed;

    /// <summary>Makes a planet that lives from now.</summary>
    /// <param name="size">the most it can carry, in bytes</param>
    /// <param name="lifeMs">life in milliseconds</param>
    /// <param name="recipient">the only one who gets the keys</param>
    public StoragePlanet(long size, long lifeMs, string recipient)
        : this(size, lifeMs, recipient, Bits.Now(), RandomNumberGenerator.GetBytes(16), RandomNumberGenerator.GetBytes(32))
    {
        if (size is < 0 or > Max || lifeMs is <= 0 or > Max || !Link.ValidId(recipient)) throw new ArgumentException("bad size, life or recipient");
    }

    private StoragePlanet(long size, long lifeMs, string recipient, long born, byte[] id, byte[] seed) =>
        (Size, _lifeMs, Recipient, _born, _id, _seed, _end) = (size, lifeMs, recipient, born, id, seed, Bits.Mono() + (born - Bits.Now()) + lifeMs);

    /// <summary>The most it can carry, in bytes.</summary>
    public long Size { get; }
    /// <summary>The only one who gets the keys.</summary>
    public string Recipient { get; }
    /// <summary>Public name of the planet. It is also in the packed file.</summary>
    public byte[] Id => (byte[])_id.Clone();
    /// <summary>End of its life, in milliseconds since 1970.</summary>
    public long EndsMs => _born + _lifeMs;
    /// <summary>Radius of a sphere with one unit of volume per byte.</summary>
    public double Radius => Math.Cbrt(3.0 * Size / (4 * Math.PI));
    /// <summary>False from the end of its life. A planet that has once ended stays ended.</summary>
    public bool Alive
    {
        get
        {
            lock (_gate)
            {
                var age = Bits.Now() - _born;
                if (age < -1000 || age >= _lifeMs || Bits.Mono() >= _end) End();
                return _seed != null;
            }
        }
    }

    /// <summary>Ends its life now. Delete every text made by <see cref="Save"/> as well.</summary>
    public void End()
    {
        lock (_gate)
        {
            if (_seed != null) CryptographicOperations.ZeroMemory(_seed);
            _seed = null;
        }
    }

    private byte[] PieceKey(ulong i)
    {
        lock (_gate)
        {
            if (!Alive) throw new Rejected("the planet is gone");
            return Bits.Hmac(_seed!, Bits.Concat(Bits.Utf8("OSF|storage|"), _id, Bits.Be64(i)));
        }
    }

    /// <summary>Encrypts everything from <paramref name="source"/> and returns the number of bytes read. A planet is loaded once.</summary>
    /// <exception cref="OsfError">the data is larger than the planet, or the planet is already loaded</exception>
    public long Pack(Stream source, Stream target)
    {
        lock (_gate)
        {
            if (_packed) throw new OsfError("the planet is already loaded");
            _packed = true;
        }
        target.Write(Magic);
        target.Write(_id);
        byte[] piece = new byte[Piece], next = new byte[Piece];
        int n = source.ReadAtLeast(piece, Piece, false);
        long total = 0;
        for (ulong i = 0; ; i++)
        {
            int more = n == Piece ? source.ReadAtLeast(next, Piece, false) : 0;
            total += n;
            if (total > Size) throw new OsfError("the planet is too small for this data");
            target.Write(Bits.Seal(PieceKey(i), new byte[12], piece.AsSpan(0, n), Aad(_id, i, more == 0)));
            if (more == 0) return total;
            (piece, next, n) = (next, piece, more);
        }
    }

    /// <summary>The owner's side of a meeting with the recipient. When it is ready, give every message to <see cref="Answer"/>.</summary>
    public Meeting Meeting(Key key, string me, long? idleMs = 60_000, long deltaMs = 2000, long activeMs = 3600_000, double? maxRttMs = null) =>
        PlanetOsf.Meeting.Accept(key, me, Recipient, [Act], idleMs, deltaMs, activeMs, maxRttMs);

    /// <summary>
    /// The key of the piece that the recipient asked for in meeting <paramref name="m"/>. When the planet has ended, the answer
    /// is the last message of the meeting and carries no key.
    /// </summary>
    /// <exception cref="Rejected">the message is refused, or the meeting is not one with the recipient about this planet</exception>
    public byte[] Answer(Meeting m, ReadOnlySpan<byte> message)
    {
        var q = m.Hear(message);
        if (m.Act != Act || m.Peer != Recipient || !m.Data.AsSpan().SequenceEqual(_id) || q.Length != 8)
        {
            m.End();
            throw new Rejected("malformed");
        }
        byte[] k;
        try { k = PieceKey(Bits.U64(q)); }
        catch (Rejected) { return m.Finish(); }
        return m.Say(k);
    }

    /// <summary>Encrypted text that <see cref="Load"/> accepts until the life ends.</summary>
    public string Save(Key key)
    {
        lock (_gate)
        {
            if (!Alive) throw new Rejected("the planet is gone");
            // two copies could be loaded with different data under the same keys
            if (!_packed) throw new OsfError("load the planet with Pack before saving it");
            return Osf.Encrypt(key, string.Create(CultureInfo.InvariantCulture,
                $"[{Size},{_lifeMs},{Bits.Quote(Recipient)},{_born},\"{Bits.Hex(_id)}\",\"{Bits.Hex(_seed!)}\",true]"), Saved);
        }
    }

    /// <summary>Reads what <see cref="Save"/>, here or in another language, has written.</summary>
    public static StoragePlanet Load(Key key, string? text)
    {
        using var d = JsonDocument.Parse(Osf.Decrypt(key, text, Saved));
        var f = d.RootElement;
        var p = new StoragePlanet(f[0].GetInt64(), f[1].GetInt64(), f[2].GetString()!, f[3].GetInt64(),
            Bits.FromHex(f[4].GetString()!), Bits.FromHex(f[5].GetString()!)) { _packed = true };
        return p.Alive ? p : throw new Rejected("the planet is gone");
    }

    internal static byte[] Aad(byte[] id, ulong i, bool last) => Bits.Concat(id, Bits.Be64(i), [last ? (byte)1 : (byte)0]);
}

/// <summary>The recipient's side of a <see cref="StoragePlanet"/>: reads a packed file, one meeting per viewing. For one thread at a time.</summary>
public sealed class Visitor
{
    private const int Head = 24, Sealed = StoragePlanet.Piece + 16;
    private readonly Stream _file;
    private readonly byte[] _id;

    /// <param name="file">a packed file that can seek. The caller closes it.</param>
    public Visitor(Stream file)
    {
        _file = file;
        var head = Read(0, Head);
        if (head.Length != Head || !head.AsSpan(0, 8).SequenceEqual(StoragePlanet.Magic)) throw new Rejected("not a storage planet");
        _id = head[8..];
        Pieces = Math.Max(1, (file.Length - Head + Sealed - 1) / Sealed);
    }

    /// <summary>Public name of the planet the file belongs to.</summary>
    public byte[] Id => (byte[])_id.Clone();
    /// <summary>Number of pieces in the file. Every piece but the last has 1 MiB of data.</summary>
    public long Pieces { get; }

    /// <summary>The recipient's side of a meeting with the owner.</summary>
    public Meeting Meeting(Key key, string me, string owner, long? idleMs = 60_000, long deltaMs = 2000, long activeMs = 3600_000, double? maxRttMs = null) =>
        PlanetOsf.Meeting.Request(key, me, owner, StoragePlanet.Act, _id, idleMs, deltaMs, activeMs, maxRttMs);

    /// <summary>Message that asks for piece <paramref name="i"/>, counted from 0.</summary>
    public byte[] Ask(Meeting m, long i) => m.Say(Bits.Be64((ulong)Check(i)));

    /// <summary>Data of piece <paramref name="i"/>, given the owner's reply to <see cref="Ask"/>.</summary>
    /// <exception cref="Rejected">the planet is gone, the key is wrong, or the file was altered or cut</exception>
    public byte[] Read(Meeting m, long i, ReadOnlySpan<byte> reply)
    {
        Check(i);
        var k = m.Hear(reply);
        if (k.Length != 32) throw new Rejected("the planet is gone");
        return Bits.Unseal(k, new byte[12], Read(Head + i * Sealed, Sealed), StoragePlanet.Aad(_id, (ulong)i, i == Pieces - 1), "wrong key, altered or truncated file");
    }

    private long Check(long i) => i >= 0 && i < Pieces ? i : throw new ArgumentOutOfRangeException(nameof(i), "no such piece");

    private byte[] Read(long at, int most)
    {
        var b = new byte[most];
        _file.Position = at;
        return b[.._file.ReadAtLeast(b, most, false)];
    }
}

/// <summary>Storage that one owner has. Planets take part of it and give it back when they end.</summary>
public sealed class Space(long capacity)
{
    private readonly List<StoragePlanet> _planets = [];

    /// <summary>Bytes that no living planet has taken.</summary>
    public long Free
    {
        get
        {
            lock (_planets)
            {
                _planets.RemoveAll(p => !p.Alive);
                return capacity - _planets.Sum(p => p.Size);
            }
        }
    }

    /// <summary>Makes a planet in this space.</summary>
    public StoragePlanet Create(long size, long lifeMs, string recipient)
    {
        lock (_planets)
        {
            if (size > Free) throw new OsfError("not enough space left");
            var p = new StoragePlanet(size, lifeMs, recipient);
            _planets.Add(p);
            return p;
        }
    }
}
