// OSF (Orbital State Function) for .NET 8+.
//
// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

using System.ComponentModel;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PlanetOsf;

// Passwordless mutual login (spec section 8) and transactions that count once.
// The three messages serialize to the same JSON as in the other languages.

/// <summary>1. Client to server.</summary>
public sealed record LoginHello([property: JsonPropertyName("user")] string User, [property: JsonPropertyName("nonce")] string Nonce);
/// <summary>2. Server to client, with the server's proof.</summary>
public sealed record LoginChallenge([property: JsonPropertyName("id")] string Id, [property: JsonPropertyName("nonce")] string Nonce,
    [property: JsonPropertyName("time")] long Time, [property: JsonPropertyName("proof")] string Proof);
/// <summary>3. Client to server, with the client's proof.</summary>
public sealed record LoginAnswer([property: JsonPropertyName("id")] string Id, [property: JsonPropertyName("time")] long Time,
    [property: JsonPropertyName("tag")] string Tag);

/// <summary>The user's side of a login.</summary>
/// <param name="user">user name</param>
/// <param name="key">the user's key</param>
/// <param name="site">the address this program is connected to, e.g. https://example.com; LoginAsync takes it from its URL.
/// Never take it from the server's answer.</param>
public sealed class LoginClient(string user, Key key, string? site = null)
{
    private readonly Key _k = key ?? throw new InvalidKey("not an osfk_ key");
    private string? _cn;

    public string User { get; } = user;

    public LoginHello Start()
    {
        _cn = Bits.Hex(RandomNumberGenerator.GetBytes(32));
        return new LoginHello(User, _cn);
    }

    /// <summary>Verifies the server first; only then produces our own proof.</summary>
    public LoginAnswer Answer(LoginChallenge? challenge) => Answer(challenge, site ?? "");

    private LoginAnswer Answer(LoginChallenge? challenge, string at)
    {
        var arrived = Bits.Mono();
        var cn = Interlocked.Exchange(ref _cn, null) ?? throw new OsfError("call Start() first");
        if (challenge is not { Id: not null } h || h.Time is < 0 or > Bits.MaxTime || !Bits.IsNonce(h.Nonce))
            throw new ServerNotAuthentic("malformed server answer");
        var u = Bits.ShaHex(User);
        if (!Osf.VerifyTag(_k, h.Time, h.Nonce, h.Proof, "login-s", $"{u}|{h.Id}|{cn}|{at}"))
            throw new ServerNotAuthentic("server proof is wrong or made for another site");
        var t = h.Time + (long)(Bits.Mono() - arrived);                     // the server's clock plus our own elapsed time
        return new LoginAnswer(h.Id, t, Osf.Tag(_k, t, cn, "login-c", $"{u}|{h.Id}|{h.Nonce}|{at}"));
    }

    // Scheme and host as browsers write them; the port only if it is not the default one.
    private static string Origin(Uri u) => $"{u.Scheme}://{(u.HostNameType == UriHostNameType.IPv6 ? u.Host : u.IdnHost)}{(u.IsDefaultPort ? "" : ":" + u.Port)}";

    /// <summary>Whole login over HTTP: POSTs JSON to two URLs of your server and returns its last answer.</summary>
    public async Task<JsonElement> LoginAsync(HttpClient http, string challengeUrl, string loginUrl, CancellationToken cancel = default)
    {
        async Task<T?> Post<T>(string url, object body)
        {
            using var r = await http.PostAsJsonAsync(url, body, cancel).ConfigureAwait(false);
            if (!r.IsSuccessStatusCode) throw new Rejected($"login refused (HTTP {(int)r.StatusCode})");
            return await r.Content.ReadFromJsonAsync<T>(cancel).ConfigureAwait(false);
        }
        LoginChallenge? challenge;
        try { challenge = await Post<LoginChallenge>(challengeUrl, Start()).ConfigureAwait(false); }
        catch (JsonException) { throw new ServerNotAuthentic("malformed server answer"); }
        return await Post<JsonElement>(loginUrl, Answer(challenge, site ?? Origin(http.BaseAddress is { } b ? new Uri(b, challengeUrl) : new Uri(challengeUrl)))).ConfigureAwait(false);
    }
}

/// <summary>Where the server keeps users, challenges and sessions. Implement it over your database.</summary>
/// <remarks>An entry is found by kind and id. <c>ttlMs == null</c> means it never expires; expired entries count as absent.</remarks>
public interface IStore
{
    /// <summary>Insert or replace.</summary>
    Task PutAsync(string kind, string id, string value, long? ttlMs = null, string group = "");
    /// <summary>Insert only if absent, atomically. False when it already exists.</summary>
    Task<bool> AddAsync(string kind, string id, string value, long? ttlMs = null, string group = "");
    Task<string?> GetAsync(string kind, string id);
    /// <summary>Read and delete, atomically: exactly one caller gets the value.</summary>
    Task<string?> TakeAsync(string kind, string id);
    Task<bool> DeleteAsync(string kind, string id);
    /// <summary>Delete every entry of a group; returns how many.</summary>
    Task<int> DeleteGroupAsync(string kind, string group);
    /// <summary>Drop expired entries.</summary>
    Task PurgeAsync();
}

/// <summary>Keeps data in memory, for one process. Data is lost on restart.</summary>
public sealed class MemoryStore : IStore
{
    private readonly record struct Entry(string Value, string Group, long Expires);
    private readonly Dictionary<(string Kind, string Id), Entry> _m = [];

    private static Entry Make(string value, long? ttlMs, string group) => new(value, group, ttlMs is { } ttl ? Bits.Now() + ttl : long.MaxValue);
    private string? Live(string kind, string id) => _m.TryGetValue((kind, id), out var e) && e.Expires > Bits.Now() ? e.Value : null;

    public Task PutAsync(string kind, string id, string value, long? ttlMs = null, string group = "")
    {
        lock (_m) _m[(kind, id)] = Make(value, ttlMs, group);
        return Task.CompletedTask;
    }
    public Task<bool> AddAsync(string kind, string id, string value, long? ttlMs = null, string group = "")
    {
        lock (_m)
        {
            if (Live(kind, id) != null) return Task.FromResult(false);
            _m[(kind, id)] = Make(value, ttlMs, group);
            return Task.FromResult(true);
        }
    }
    public Task<string?> GetAsync(string kind, string id) { lock (_m) return Task.FromResult(Live(kind, id)); }
    public Task<string?> TakeAsync(string kind, string id)
    {
        lock (_m) { var v = Live(kind, id); _m.Remove((kind, id)); return Task.FromResult(v); }
    }
    public Task<bool> DeleteAsync(string kind, string id) { lock (_m) return Task.FromResult(_m.Remove((kind, id))); }
    public Task<int> DeleteGroupAsync(string kind, string group) => Drop((k, e) => k == kind && e.Group == group);
    public Task PurgeAsync() { var now = Bits.Now(); return Drop((_, e) => e.Expires <= now); }

    private Task<int> Drop(Func<string, Entry, bool> which)
    {
        lock (_m)
        {
            var old = _m.Where(x => which(x.Key.Kind, x.Value)).Select(x => x.Key).ToList();
            foreach (var k in old) _m.Remove(k);
            return Task.FromResult(old.Count);
        }
    }
}

/// <summary>The server's side of a login, with sessions.</summary>
/// <param name="master">key that encrypts user keys at rest; keep it out of the database</param>
/// <param name="store">where data is kept; in memory if left out</param>
/// <param name="deltaMs">how old an answer may be</param>
/// <param name="sessionTtlMs">how long a session lasts</param>
/// <param name="site">the address users connect to, e.g. https://example.com. Set it: without it, a site that relays messages
/// between a user and this server in real time can take over the login.</param>
public sealed class LoginServer(Key master, IStore? store = null, long deltaMs = 5000, long sessionTtlMs = 12 * 3600_000, string site = "")
{
    private readonly Key _m = master ?? throw new InvalidKey("not an osfk_ key");
    private readonly IStore _store = store ?? new MemoryStore();

    /// <summary>Create a user. Returns the key text; deliver it once over HTTPS.</summary>
    /// <exception cref="ArgumentException">unless the name has 1 to 128 characters without '|' and line breaks and differs from the site</exception>
    public async Task<string> EnrollAsync(string user, string? keyText = null)
    {
        if (!IsName(user)) throw new ArgumentException("a user name has 1 to 128 characters without '|' and line breaks", nameof(user));
        keyText ??= Osf.NewKey();
        Key.Parse(keyText);
        if (!await _store.AddAsync("user", Bits.ShaHex(user), Osf.Encrypt(_m, keyText, "user|" + user)).ConfigureAwait(false))
            throw new AlreadyEnrolled(user);
        return keyText;
    }
    private bool IsName(string? s)
    {
        if (string.IsNullOrEmpty(s) || s == site || s.AsSpan().IndexOfAny('|', '\n') >= 0) return false;
        int n = 0;
        for (int i = 0; i < s.Length; i++, n++)                        // characters, not UTF-16 units; no lone surrogates
            if (char.IsSurrogate(s[i]) && !(i + 1 < s.Length && char.IsSurrogatePair(s[i], s[++i]))) return false;
        return n <= 128;
    }
    public async Task<bool> IsEnrolledAsync(string user) => await _store.GetAsync("user", Bits.ShaHex(user)).ConfigureAwait(false) != null;
    /// <summary>Give an existing user a new key in one step and end all sessions. Returns the new key text.
    /// Ask for a login with the old key first; a session alone should not be enough.</summary>
    public async Task<string> ReplaceKeyAsync(string user, string? keyText = null)
    {
        keyText ??= Osf.NewKey();
        Key.Parse(keyText);
        if (!await IsEnrolledAsync(user).ConfigureAwait(false)) throw new ArgumentException("no such user", nameof(user));
        await _store.PutAsync("user", Bits.ShaHex(user), Osf.Encrypt(_m, keyText, "user|" + user)).ConfigureAwait(false);
        await LogoutEverywhereAsync(user).ConfigureAwait(false);
        return keyText;
    }
    public async Task RemoveAsync(string user)
    {
        await _store.DeleteAsync("user", Bits.ShaHex(user)).ConfigureAwait(false);
        await LogoutEverywhereAsync(user).ConfigureAwait(false);
    }
    private async Task<Key?> UserKey(string user) => Open(user, await _store.GetAsync("user", Bits.ShaHex(user)).ConfigureAwait(false));
    private Key? Open(string user, string? r) => r == null ? null : Key.Parse(Osf.DecryptText(_m, r, "user|" + user));

    /// <summary>Answer to the client's first message. Unknown users get an answer that looks the same.</summary>
    public async Task<LoginChallenge> ChallengeAsync(string? user, string? clientNonce)
    {
        if (string.IsNullOrEmpty(user) || user.EnumerateRunes().Count() > 256 || !Bits.IsNonce(clientNonce)) throw new Rejected("malformed");
        await _store.PurgeAsync().ConfigureAwait(false);
        var key = await UserKey(user).ConfigureAwait(false) ?? Key.FromSeed(0, _m.Mac("dummy|" + user));
        string id = Bits.Hex(RandomNumberGenerator.GetBytes(16)), nonce = Bits.Hex(RandomNumberGenerator.GetBytes(32));
        var time = Bits.Now();
        await _store.PutAsync("chal", id, $"[{Bits.Quote(user)},\"{clientNonce}\",\"{nonce}\",{time}]", 60_000).ConfigureAwait(false);
        return new LoginChallenge(id, nonce, time, Osf.Tag(key, time, nonce, "login-s", $"{Bits.ShaHex(user)}|{id}|{clientNonce}|{site}"));
    }
    /// <inheritdoc cref="ChallengeAsync(string?, string?)"/>
    public Task<LoginChallenge> ChallengeAsync(LoginHello? hello) => ChallengeAsync(hello?.User, hello?.Nonce);

    /// <summary>Check the client's answer. Returns a session token, or null.</summary>
    public async Task<string?> LoginAsync(LoginAnswer? answer)
    {
        if (answer is not { Id: not null } a) return null;
        var rec = await _store.TakeAsync("chal", a.Id).ConfigureAwait(false);          // single use, consumed even on failure
        if (rec == null) return null;
        var r = JsonSerializer.Deserialize<JsonElement>(rec);
        string user = r[0].GetString()!, cn = r[1].GetString()!, sn = r[2].GetString()!;
        var u = Bits.ShaHex(user);
        var enrolled = await _store.GetAsync("user", u).ConfigureAwait(false);
        var key = Open(user, enrolled);
        if (key == null || a.Time < r[3].GetInt64() || a.Time > Bits.MaxTime) return null;
        var age = Bits.Now() - a.Time;
        if (age < -1000 || age > deltaMs) return null;
        if (!Osf.VerifyTag(key, a.Time, cn, a.Tag, "login-c", $"{u}|{a.Id}|{sn}|{site}")) return null;
        return await OpenSessionAsync(user, enrolled!).ConfigureAwait(false);
    }

    private async Task<string?> OpenSessionAsync(string user, string enrolled)
    {
        string u = Bits.ShaHex(user), token = Bits.Hex(RandomNumberGenerator.GetBytes(32));   // only its hash is stored
        await _store.PutAsync("sess", Bits.ShaHex(token), user, sessionTtlMs, u).ConfigureAwait(false);
        if (await _store.GetAsync("user", u).ConfigureAwait(false) != enrolled)        // key replaced or user removed meanwhile
        {
            await LogoutAsync(token).ConfigureAwait(false);
            return null;
        }
        return token;
    }

    // Meetings need X25519, which is in the package PlanetOsf.Link. Its LoginMeetings builds on the three methods below.

    /// <summary>What a meeting with this user needs. Not for general use: call <c>MeetAsync</c> of PlanetOsf.Link.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public async Task<(string Site, long DeltaMs, Key Key, string? Enrolled)> MeetingAsync(string? user)
    {
        if (site.Length == 0) throw new OsfError("LoginServer(site: ...) is needed: it is this server's name in a meeting");
        if (!IsName(user)) throw new Rejected("malformed");
        var enrolled = await _store.GetAsync("user", Bits.ShaHex(user!)).ConfigureAwait(false);
        return (site, deltaMs, Open(user!, enrolled) ?? Key.FromSeed(0, _m.Mac("dummy|" + user)), enrolled);
    }
    /// <summary>Whether the user still has the key of <see cref="MeetingAsync"/>.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public async Task<bool> IsCurrentAsync(string user, string enrolled) =>
        await _store.GetAsync("user", Bits.ShaHex(user)).ConfigureAwait(false) == enrolled;
    /// <summary>Session after a meeting that was checked by PlanetOsf.Link, or null.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public async Task<string?> SessionAfterMeetingAsync(string user, string enrolled)
    {
        await _store.PurgeAsync().ConfigureAwait(false);
        return await OpenSessionAsync(user, enrolled).ConfigureAwait(false);
    }

    /// <summary>User of a session, or null.</summary>
    public async Task<string?> WhoamiAsync(string? token) =>
        Bits.IsNonce(token) ? await _store.GetAsync("sess", Bits.ShaHex(token!)).ConfigureAwait(false) : null;
    public async Task<bool> LogoutAsync(string? token) =>
        Bits.IsNonce(token) && await _store.DeleteAsync("sess", Bits.ShaHex(token!)).ConfigureAwait(false);
    /// <summary>Ends every session of a user; returns how many.</summary>
    public Task<int> LogoutEverywhereAsync(string user) => _store.DeleteGroupAsync("sess", Bits.ShaHex(user));
}

/// <summary>Accepts each signed transaction once, within <paramref name="maxAgeMs"/>.</summary>
public sealed class TxVerifier(IStore? store = null, long maxAgeMs = 60_000)
{
    private readonly IStore _store = store ?? new MemoryStore();

    public async Task<bool> AcceptAsync(Key key, object? tx, string? token) =>
        Osf.Verify(key, Osf.CanonicalTx(tx), token, "tx", maxAgeMs)
        && await _store.AddAsync("tx", Bits.ShaHex(token!), "1", maxAgeMs * 2 + 2000).ConfigureAwait(false);
}
