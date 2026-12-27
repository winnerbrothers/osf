// OSF (Orbital State Function) for .NET 8+.
//
// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

using System.Collections;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PlanetOsf;

/// <summary>Base class: whatever the library refuses throws this or a subclass.</summary>
public class OsfError(string message) : Exception(message);
/// <summary>The text is not an <c>osfk_</c> key. The message never contains the text.</summary>
public sealed class InvalidKey(string message) : OsfError(message);
/// <summary>Data failed authentication, was altered, expired or replayed.</summary>
public sealed class Rejected(string reason) : OsfError(reason)
{
    /// <summary>Short reason, for logs.</summary>
    public string Reason => Message;
}
public sealed class AlreadyEnrolled(string user) : OsfError(user);
/// <summary>The server could not prove that it holds this user's key. Do not continue.</summary>
public sealed class ServerNotAuthentic(string message) : OsfError(message);

/// <summary>Point and rotation conditions derived from a key (spec section 3). Phases are 64-bit fractions of a turn.</summary>
public sealed class Planet
{
    public required ulong Lon { get; init; }
    public required ulong Lat { get; init; }
    public required ulong Az { get; init; }
    public required ulong Wh { get; init; }
    public required ulong Wv { get; init; }
}

/// <summary>A shared secret key. Key text (<c>osfk_...</c>) converts to it, so every function also takes the text.</summary>
public sealed class Key
{
    private readonly byte[] _seed;
    private Planet? _own;

    private Key(long t0, byte[] seed) { T0 = t0; _seed = seed; }

    /// <summary>Creation time, Unix milliseconds.</summary>
    public long T0 { get; }

    public static Key Parse(string? text)
    {
        byte[]? raw = null;
        try { if (text != null && text.StartsWith("osfk_", StringComparison.Ordinal)) raw = Bits.UnB64u(text[5..]); } catch (Rejected) { }
        if (raw?.Length != 40 || Bits.U64(raw) > (ulong)Bits.MaxTime) throw new InvalidKey("not an osfk_ key");
        return FromSeed((long)Bits.U64(raw), raw.AsSpan(8));
    }
    /// <param name="t0">creation time, Unix milliseconds</param>
    /// <param name="seed">32 uniformly random bytes</param>
    public static Key FromSeed(long t0, ReadOnlySpan<byte> seed)
    {
        if (t0 is < 0 or > Bits.MaxTime) throw new InvalidKey("creation time out of range");
        if (seed.Length != 32) throw new InvalidKey("seed must be 32 bytes");
        return new Key(t0, seed.ToArray());
    }
    public static implicit operator Key(string? text) => Parse(text);

    /// <summary>HMAC-SHA-256 under the seed: the only operation that touches the secret.</summary>
    public byte[] Mac(ReadOnlySpan<byte> message) => Bits.Hmac(_seed, message);
    public byte[] Mac(string message) => Mac(Bits.Utf8(message));

    /// <summary>Safe to show or log.</summary>
    public string Fingerprint() => Bits.Hex(Mac("OSF|fingerprint"))[..16];
    /// <summary>Shows the fingerprint, never the secret.</summary>
    public override string ToString() => $"osf.Key {Fingerprint()}";

    /// <param name="dev">device label; empty for tags and data encryption</param>
    public Planet Planet(string dev = "")
    {
        if (dev == "" && _own is { } known) return known;
        byte[] a = Mac($"OSF|planet|position|{T0}|{dev}"), r = Mac($"OSF|planet|rotation|{T0}|{dev}");
        var p = new Planet { Lon = Bits.U64(a), Lat = Bits.U64(a, 8), Az = Bits.U64(a, 16), Wh = Bits.U64(r) | 1, Wv = Bits.U64(r, 8) | 1 };
        if (dev == "") _own = p;
        return p;
    }
    /// <summary>Canonical text of the planet's state at time <paramref name="t"/>.</summary>
    public string State(long t)
    {
        var p = Planet();
        var dt = unchecked((ulong)(t - T0));
        return unchecked($"OSF|state|{t}|{Bits.Hex(p.Lon + p.Wh * dt)}|{Bits.Hex(p.Lat + p.Wv * dt)}|{Bits.Hex(p.Az)}");
    }
    public byte[] StateKey(long t) => Mac(State(t));
}

/// <summary>Encrypt, sign and protect keys. <c>var box = Osf.Encrypt(key, "hello");</c></summary>
public static class Osf
{
    /// <summary>Create a key as text. Whoever has it has your access.</summary>
    public static string NewKey() => "osfk_" + Bits.B64u(Bits.Concat(Bits.Be64((ulong)Bits.Now()), RandomNumberGenerator.GetBytes(32)));

    private static Key Need(Key? key) => key ?? throw new InvalidKey("not an osfk_ key");
    private static bool TagArgs(long t, string? nonce, string? domain) =>
        Bits.IsDomain(domain) && Bits.IsTagNonce(nonce) && t is >= 0 and <= Bits.MaxTime;

    /// <summary>Authentication tag for one instant (spec section 4): 64 hex characters.</summary>
    public static string Tag(Key key, long t, string nonce, string domain = "auth", string aad = "")
    {
        if (!TagArgs(t, nonce, domain)) throw new ArgumentException("bad domain, nonce or time");
        return Bits.Hex(Bits.Hmac(Need(key).StateKey(t), Bits.Utf8($"OSF|tag|{domain}|{t}|{nonce}|{aad}")));
    }
    public static bool VerifyTag(Key key, long t, string? nonce, string? candidate, string domain = "auth", string aad = "")
    {
        Need(key);
        return TagArgs(t, nonce, domain) && Bits.CtEqual(Tag(key, t, nonce!, domain, aad), candidate);
    }

    /// <summary>Authenticate data. Both sides need the same key, so it proves nothing to third parties.</summary>
    /// <param name="now">signing time, Unix milliseconds; the current time if left out</param>
    public static string Sign(Key key, ReadOnlySpan<byte> data, string purpose = "data", long? now = null)
    {
        var t = now ?? Bits.Now();
        var n = Bits.Hex(RandomNumberGenerator.GetBytes(16));
        return $"osfs.{t}.{n}.{Tag(key, t, n, purpose, Bits.ShaHex(data))}";
    }
    /// <inheritdoc cref="Sign(Key, ReadOnlySpan{byte}, string, long?)"/>
    public static string Sign(Key key, string data, string purpose = "data", long? now = null) => Sign(key, Bits.Utf8(data), purpose, now);

    /// <summary>True only if the token was made with this key for exactly this data and purpose.</summary>
    /// <param name="maxAgeMs">refuse tokens older than this; no limit if left out</param>
    public static bool Verify(Key key, ReadOnlySpan<byte> data, string? token, string purpose = "data", long? maxAgeMs = null, long? now = null)
    {
        Need(key);
        var p = token?.Split('.') ?? [];
        if (p.Length != 4 || p[0] != "osfs") return false;
        long t;
        try { t = Bits.ParseTime(p[1]); } catch (Rejected) { return false; }
        if (maxAgeMs is { } max && ((now ?? Bits.Now()) - t is var age) && (age < -1000 || age > max)) return false;
        return VerifyTag(key, t, p[2], p[3], purpose, Bits.ShaHex(data));
    }
    /// <inheritdoc cref="Verify(Key, ReadOnlySpan{byte}, string?, string, long?, long?)"/>
    public static bool Verify(Key key, string data, string? token, string purpose = "data", long? maxAgeMs = null, long? now = null) =>
        Bits.IsText(data) && Verify(key, Bits.Utf8(data), token, purpose, maxAgeMs, now);

    /// <summary>Encrypt text or bytes. The result is plain ASCII: safe for a database column, JSON or a URL.</summary>
    /// <param name="aad">context that must be the same when decrypting; not secret</param>
    public static string Encrypt(Key key, ReadOnlySpan<byte> data, string aad = "")
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16), iv = RandomNumberGenerator.GetBytes(12);
        var t = Bits.Now();
        var head = $"osfe.{t}.{Bits.B64u(salt)}";
        return $"{head}." + Bits.B64u(Bits.Concat(iv, Bits.Seal(DataKey(key, t, salt), iv, data, Bits.Utf8($"{head}|{aad}"))));
    }
    /// <inheritdoc cref="Encrypt(Key, ReadOnlySpan{byte}, string)"/>
    public static string Encrypt(Key key, string data, string aad = "") => Encrypt(key, Bits.Utf8(data), aad);

    /// <summary>Returns the original bytes. Throws <see cref="Rejected"/> if the key is wrong or anything was altered.</summary>
    public static byte[] Decrypt(Key key, string? box, string aad = "")
    {
        Need(key);
        var p = Parts(box, "osfe");
        var t = Bits.ParseTime(p[1]);
        var (salt, raw) = SaltAndBody(p);
        return Bits.Unseal(DataKey(key, t, salt), raw.AsSpan(0, 12), raw.AsSpan(12), Bits.Utf8($"osfe.{p[1]}.{p[2]}|{aad}"), "wrong key or altered data");
    }
    /// <summary><see cref="Decrypt"/> for data that was text.</summary>
    public static string DecryptText(Key key, string? box, string aad = "") => Bits.StrictText(Decrypt(key, box, aad));

    private const int Chunk = 65536;
    private static readonly byte[] FileMagic = "OSFFILE\n"u8.ToArray();

    /// <summary>Encrypt a file of any size with constant memory.</summary>
    public static void EncryptFile(Key key, string source, string target) => Transform(source, target, (i, o) => EncryptStream(key, i, o));
    /// <summary>Decrypt what EncryptFile of any language wrote. The target appears only if the whole file is authentic.</summary>
    public static void DecryptFile(Key key, string source, string target) => Transform(source, target, (i, o) => DecryptStream(key, i, o));

    /// <summary>Reads <paramref name="source"/> to its end.</summary>
    public static void EncryptStream(Key key, Stream source, Stream target)
    {
        var head = Bits.Concat(FileMagic, Bits.Be64((ulong)Bits.Now()), RandomNumberGenerator.GetBytes(16));
        var k = FileKey(key, head);
        target.Write(head);
        Chunks(source, target, Chunk, (iv, b) => Bits.Seal(k, iv, b, head));
    }
    /// <summary>Writes only authentic data, but only a normal return proves that the data is complete.</summary>
    public static void DecryptStream(Key key, Stream source, Stream target)
    {
        Need(key);
        var head = new byte[32];
        if (source.ReadAtLeast(head, 32, false) != 32 || !head.AsSpan(0, 8).SequenceEqual(FileMagic) || Bits.U64(head, 8) > (1UL << 53) - 1) throw new Rejected("not an OSF file");
        var k = FileKey(key, head);
        Chunks(source, target, Chunk + 16, (iv, b) => Bits.Unseal(k, iv, b, head, "wrong key, altered or truncated file"));
    }
    private static byte[] FileKey(Key key, byte[] head) => Bits.Hmac(Need(key).StateKey((long)Bits.U64(head, 8)), Bits.Utf8($"OSF|file|{Bits.Hex(head.AsSpan(16))}"));
    private delegate byte[] Step(byte[] iv, ReadOnlySpan<byte> chunk);
    private static void Chunks(Stream source, Stream target, int size, Step step)
    {
        byte[] cur = new byte[size], next = new byte[size];
        var n = source.ReadAtLeast(cur, size, false);
        for (ulong i = 0; ; i++)
        {
            var more = n == size ? source.ReadAtLeast(next, size, false) : 0;
            target.Write(step(Bits.Concat(new byte[3], Bits.Be64(i), [(byte)(more == 0 ? 1 : 0)]), cur.AsSpan(0, n)));
            if (more == 0) return;
            (cur, next, n) = (next, cur, more);
        }
    }
    // A temporary file is renamed, so that a failure never leaves partial output.
    private static void Transform(string source, string target, Action<Stream, Stream> run)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;      // as in the other languages
        var tmp = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(target))!, ".osf-" + Bits.Hex(RandomNumberGenerator.GetBytes(8)));
        try
        {
            using (var i = File.OpenRead(source))
            using (var o = new FileStream(tmp, options)) { run(i, o); o.Flush(true); }            // on the disk: the caller may delete the source next
            File.Move(tmp, target, true);
        }
        finally { File.Delete(tmp); }
    }

    private static byte[] DataKey(Key key, long t, byte[] salt) => Bits.Hmac(Need(key).StateKey(t), Bits.Utf8($"OSF|enc|{Bits.Hex(salt)}"));
    private static string[] Parts(string? s, string prefix)
    {
        var p = s?.Split('.') ?? [];
        return p.Length == 4 && p[0] == prefix ? p : throw new Rejected("malformed");
    }
    private static (byte[] Salt, byte[] Body) SaltAndBody(string[] p)
    {
        byte[] salt = Bits.UnB64u(p[2]), raw = Bits.UnB64u(p[3]);
        return salt.Length == 16 && raw.Length >= 28 ? (salt, raw) : throw new Rejected("malformed");
    }

    private const int Rounds = 600_000;
    private static byte[] PasswordKey(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(Bits.Utf8(password), salt, Rounds, HashAlgorithmName.SHA256, 32);

    /// <summary>Protect key text with a password, for backups. Strength is the strength of the password.</summary>
    public static string LockKey(string keyText, string password)
    {
        Key.Parse(keyText);
        byte[] salt = RandomNumberGenerator.GetBytes(16), iv = RandomNumberGenerator.GetBytes(12);
        var head = $"osfl.{Rounds}.{Bits.B64u(salt)}";
        return $"{head}." + Bits.B64u(Bits.Concat(iv, Bits.Seal(PasswordKey(password, salt), iv, Bits.Utf8(keyText), Bits.Utf8(head))));
    }
    /// <summary>Returns the key text, or throws <see cref="Rejected"/>.</summary>
    public static string UnlockKey(string? locked, string password)
    {
        var p = Parts(locked, "osfl");
        if (p[1] != $"{Rounds}") throw new Rejected("malformed");
        var (salt, raw) = SaltAndBody(p);
        return Bits.StrictText(Bits.Unseal(PasswordKey(password, salt), raw.AsSpan(0, 12), raw.AsSpan(12),
            Bits.Utf8($"osfl.{p[1]}.{p[2]}"), "wrong password or altered data"));
    }

    /// <summary>One text per transaction: keys sorted, no spaces. Takes anonymous objects, dictionaries with text keys, lists, JSON
    /// elements, text, whole numbers up to 2^53-1, booleans and null.</summary>
    /// <remarks>Anything else is refused, because a tuple, a record or an object of a class could be signed without a part of its
    /// contents. Amounts must be integers (smallest unit) or strings.</remarks>
    /// <exception cref="ArgumentException">if it is not such data</exception>
    public static string CanonicalTx(object? tx)
    {
        var b = new StringBuilder();
        try { Canonical(tx, b, 0); }
        catch (InvalidOperationException) { throw new ArgumentException("not valid text"); }      // half of a surrogate pair in a JsonElement
        return b.ToString();
    }
    private static void Canonical(object? v, StringBuilder b, int depth)
    {
        if (depth > 500) throw new ArgumentException("data is nested too deeply");
        switch (v)
        {
            case null: b.Append("null"); break;
            case bool x: b.Append(x ? "true" : "false"); break;
            case string x: Text(x, b); break;
            case sbyte or byte or short or ushort or int or uint or long or ulong or float or double or decimal:
                if (v is float or double && !double.IsFinite(Convert.ToDouble(v, CultureInfo.InvariantCulture))) throw new ArgumentException(OnlyWhole);
                var n = v is ulong u ? u : v is decimal m ? m : v is float or double ? Whole(Convert.ToDouble(v, CultureInfo.InvariantCulture)) : Convert.ToInt64(v, CultureInfo.InvariantCulture);
                if (n != decimal.Truncate(n) || n is < -Bits.MaxTime or > Bits.MaxTime) throw new ArgumentException(OnlyWhole);
                b.Append(((long)n).ToString(CultureInfo.InvariantCulture));
                break;
            case JsonElement { ValueKind: JsonValueKind.Null }: b.Append("null"); break;
            case JsonElement { ValueKind: JsonValueKind.True }: b.Append("true"); break;
            case JsonElement { ValueKind: JsonValueKind.False }: b.Append("false"); break;
            case JsonElement { ValueKind: JsonValueKind.String } x: Text(x.GetString()!, b); break;
            case JsonElement { ValueKind: JsonValueKind.Number } x: Canonical(x.TryGetInt64(out var l) ? l : throw new ArgumentException(OnlyWhole), b, depth); break;
            case JsonElement { ValueKind: JsonValueKind.Array } x: List(x.EnumerateArray().Select(e => (object?)e), b, depth); break;
            case JsonElement { ValueKind: JsonValueKind.Object } x: Members(x.EnumerateObject().Select(p => (p.Name, (object?)p.Value)), b, depth); break;
            case JsonDocument x: Canonical(x.RootElement, b, depth); break;
            case JsonObject x: Members(x.Select(p => (p.Key, (object?)p.Value)), b, depth); break;
            case JsonArray x: List(x, b, depth); break;
            case JsonValue x: Canonical(x.TryGetValue<JsonElement>(out var e1) ? e1 : x.GetValue<object>(), b, depth); break;
            case IEnumerable when !Plain(v): throw new ArgumentException($"{v.GetType()} may hold more than its elements: copy it to a dictionary or a list");
            case IDictionary x: Members(x.Keys.Cast<object>().Select(k => (k as string ?? throw new ArgumentException("names must be text"), x[k])), b, depth); break;
            case IEnumerable<KeyValuePair<string, object?>> x: Members(x.Select(p => (p.Key, p.Value)), b, depth); break;
            case byte[] or ArraySegment<byte>: throw new ArgumentException("bytes have no agreed JSON form: use text");
            case IEnumerable x: List(x.Cast<object?>(), b, depth); break;
            default:
                var type = v.GetType();
                if (!type.Name.Contains("AnonymousType", StringComparison.Ordinal) || !type.IsDefined(typeof(CompilerGeneratedAttribute), false))
                    throw new ArgumentException($"not JSON data: {type.Name}. Use an anonymous object, a dictionary, a list, text, whole numbers and booleans");
                Members(type.GetProperties().Select(p => (p.Name, p.GetValue(v))), b, depth);
                break;
        }
    }
    /// <summary>Collections whose elements are all they hold: arrays, those of .NET in the usual namespaces, LINQ, and what the compiler
    /// makes for <c>[1, 2]</c> and <c>yield return</c>. Not a NameValueCollection, an XML node, a group of LINQ or a class of a program.</summary>
    private static bool Plain(object v)
    {
        var t = v.GetType();
        if (v is Array { Rank: 1 }) return true;
        if (t.IsDefined(typeof(CompilerGeneratedAttribute), false) || t.Name.StartsWith("<>z__ReadOnly", StringComparison.Ordinal)) return true;
        if (t.Assembly.GetName().Name is not { } a || !(a.StartsWith("System.", StringComparison.Ordinal) || a is "mscorlib")) return false;
        return t.Namespace switch
        {
            "System.Collections" or "System.Collections.Generic" or "System.Collections.ObjectModel" or "System.Collections.Concurrent" or "System.Collections.Immutable" or "System.Collections.Frozen" or "System.Dynamic" => true,
            "System" => t.Name == "ArraySegment`1",
            "System.Collections.Specialized" => v is IDictionary or IList,
            "System.Linq" => !t.GetInterfaces().Any(i => i.IsGenericType && (i.GetGenericTypeDefinition() == typeof(IGrouping<,>) || i.GetGenericTypeDefinition() == typeof(ILookup<,>))),
            _ => false,
        };
    }
    private const string OnlyWhole = "use integers (smallest unit) or strings for amounts";
    private static decimal Whole(double d) => Math.Abs(d) <= Bits.MaxTime ? (decimal)d : throw new ArgumentException(OnlyWhole);
    private static void Text(string s, StringBuilder b) => b.Append(Bits.IsText(s) ? Bits.Quote(s) : throw new ArgumentException("not valid text"));
    private static void List(IEnumerable<object?> items, StringBuilder b, int depth)
    {
        b.Append('[');
        foreach (var x in items) { Canonical(x, b, depth + 1); b.Append(','); }
        Close(b, ']');
    }
    private static void Members(IEnumerable<(string Name, object? Value)> items, StringBuilder b, int depth)
    {
        b.Append('{');
        string? last = null;
        foreach (var (name, value) in items.OrderBy(x => Bits.Utf8(x.Name), ByteOrder))      // UTF-8 order = code point order
        {
            if (name == last) throw new ArgumentException("the same name appears twice");
            Text(last = name, b);
            b.Append(':');
            Canonical(value, b, depth + 1);
            b.Append(',');
        }
        Close(b, '}');
    }
    private static void Close(StringBuilder b, char end) { if (b[^1] == ',') b.Length--; b.Append(end); }
    private static readonly Comparer<byte[]> ByteOrder = Comparer<byte[]>.Create((x, y) => x.AsSpan().SequenceCompareTo(y));

    /// <summary>Sign a transaction. <see cref="TxVerifier"/> accepts it once.</summary>
    public static string SignTx(Key key, object? tx) => Sign(key, CanonicalTx(tx), "tx");
}
