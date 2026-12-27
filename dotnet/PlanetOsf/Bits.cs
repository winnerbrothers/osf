// OSF (Orbital State Function) for .NET 8+.
//
// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace PlanetOsf;

/// <summary>Encodings and thin wrappers over the platform's cryptography. Compiled into both packages.</summary>
internal static class Bits
{
    public const long MaxTime = (1L << 53) - 1;
    private static readonly UTF8Encoding Strict = new(false, true);

    /// <summary>Refuses half of a surrogate pair (an ArgumentException) instead of replacing it: two different texts must not become the same bytes.</summary>
    public static byte[] Utf8(string s) => Strict.GetBytes(s);
    public static bool IsText(string s)
    {
        for (var i = 0; i < s.Length; i++)
            if (char.IsSurrogate(s[i]) && !(i + 1 < s.Length && char.IsSurrogatePair(s[i], s[++i]))) return false;
        return true;
    }
    /// <summary>A time in milliseconds. Larger values would overflow when they are added to the clock.</summary>
    public static long Span(long ms) => ms is >= 0 and <= MaxTime ? ms : throw new ArgumentOutOfRangeException(nameof(ms), "a time has 0 to 2^53-1 milliseconds");
    public static string StrictText(byte[] b)
    {
        try { return Strict.GetString(b); } catch (DecoderFallbackException) { throw new Rejected("malformed"); }
    }
    public static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexString(b).ToLowerInvariant();
    public static string Hex(ulong n) => n.ToString("x16", CultureInfo.InvariantCulture);
    public static bool IsHex(string? s, int length) => s?.Length == length && s.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    public static bool IsNonce(string? s) => IsHex(s, 64);
    public static byte[] FromHex(string s) => s.Length % 2 == 0 && IsHex(s, s.Length) ? Convert.FromHexString(s) : throw new Rejected("malformed");

    private static bool IsUrlChar(char c) => char.IsAsciiLetterOrDigit(c) || c is '-' or '_';
    public static bool IsTagNonce(string? s) => s?.Length <= 128 && s.All(IsUrlChar);
    public static bool IsDomain(string? s) => s?.Length is >= 1 and <= 32 && s.All(c => IsUrlChar(c) && !char.IsAsciiLetterUpper(c));

    public static string B64u(ReadOnlySpan<byte> b) => Convert.ToBase64String(b).Replace('+', '-').Replace('/', '_').TrimEnd('=');
    public static byte[] UnB64u(string s)
    {
        if (s.Length % 4 == 1 || !s.All(IsUrlChar)) throw new Rejected("malformed");
        var b = Convert.FromBase64String(s.Replace('-', '+').Replace('_', '/') + new string('=', (4 - s.Length % 4) % 4));
        return B64u(b) == s ? b : throw new Rejected("malformed");          // exactly one accepted encoding per value
    }
    public static long ParseTime(string s)
    {
        if (s.Length is 0 or > 16 || !s.All(char.IsAsciiDigit) || (s[0] == '0' && s.Length > 1)) throw new Rejected("malformed");
        var t = long.Parse(s, CultureInfo.InvariantCulture);
        return t <= MaxTime ? t : throw new Rejected("malformed");
    }

    public static byte[] Be64(ulong n) { var b = new byte[8]; BinaryPrimitives.WriteUInt64BigEndian(b, n); return b; }
    public static ulong U64(ReadOnlySpan<byte> b, int at = 0) => BinaryPrimitives.ReadUInt64BigEndian(b[at..]);
    public static byte[] Concat(params byte[][] parts)
    {
        var r = new byte[parts.Sum(p => p.Length)];
        var o = 0;
        foreach (var p in parts) { p.CopyTo(r, o); o += p.Length; }
        return r;
    }

    public static byte[] Sha(ReadOnlySpan<byte> d) => SHA256.HashData(d);
    public static string ShaHex(ReadOnlySpan<byte> d) => Hex(SHA256.HashData(d));
    public static string ShaHex(string s) => ShaHex(Utf8(s));
    public static byte[] Hmac(byte[] key, ReadOnlySpan<byte> msg) => HMACSHA256.HashData(key, msg);
    public static bool CtEqual(string a, string? b) => b != null && CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    /// <summary>AES-256-GCM; returns ciphertext followed by the 16-byte tag.</summary>
    public static byte[] Seal(byte[] key, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> data, ReadOnlySpan<byte> aad)
    {
        var r = new byte[data.Length + 16];
        using var gcm = new AesGcm(key, 16);
        gcm.Encrypt(iv, data, r.AsSpan(0, data.Length), r.AsSpan(data.Length), aad);
        return r;
    }
    public static byte[] Unseal(byte[] key, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> box, ReadOnlySpan<byte> aad, string why)
    {
        if (box.Length < 16) throw new Rejected(why);
        var r = new byte[box.Length - 16];
        using var gcm = new AesGcm(key, 16);
        try { gcm.Decrypt(iv, box[..^16], box[^16..], r, aad); }
        catch (AuthenticationTagMismatchException) { throw new Rejected(why); }
        return r;
    }

    /// <summary>JSON string literal, written as JavaScript's JSON.stringify writes it.</summary>
    public static string Quote(string s)
    {
        var b = new StringBuilder("\"");
        for (var i = 0; i < s.Length; i++)
        {
            var c = s[i];
            if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { b.Append(c).Append(s[++i]); continue; }
            switch (c)
            {
                case '"': b.Append("\\\""); break;
                case '\\': b.Append("\\\\"); break;
                case '\b': b.Append("\\b"); break;
                case '\f': b.Append("\\f"); break;
                case '\n': b.Append("\\n"); break;
                case '\r': b.Append("\\r"); break;
                case '\t': b.Append("\\t"); break;
                default: if (c < ' ' || char.IsSurrogate(c)) b.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture)); else b.Append(c); break;
            }
        }
        return b.Append('"').ToString();
    }

    /// <summary>Wall clock, Unix milliseconds.</summary>
    public static long Now() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    /// <summary>Monotonic clock, milliseconds.</summary>
    public static double Mono() => Stopwatch.GetTimestamp() * 1000.0 / Stopwatch.Frequency;
}
