// OSF (Orbital State Function) for .NET 8+.
//
// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

// No arguments: known answers and behaviour tests; exit code 1 on failure.
// With arguments it speaks the protocols of interop/: `connect|accept key me peer`, `request|admit key me peer` (a meeting), `["function", ...]`, or a file of fuzz cases.
// `["serve"]` is a login server for interop.py.
using System.Globalization;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using PlanetOsf;

Console.OutputEncoding = new UTF8Encoding(false);
if (args.Length > 0)
{
    try
    {
        if (args is ["login", ..]) return await LoginPeer(args);
        if (args.Length == 3) return StorePeer(args);
        if (args.Length == 4 && args[0] is "enc" or "dec")
        {
            try { if (args[0] == "enc") Osf.EncryptFile(args[1], args[2], args[3]); else Osf.DecryptFile(args[1], args[2], args[3]); return 0; }
            catch (OsfError e) { Console.Error.WriteLine(e.Message); return 1; }
        }
        if (args.Length == 4) return args[0] is "request" or "admit" ? MeetingPeer(args) : Peer(args);
        Console.Write(args[0].StartsWith('[') ? Call(args[0]) : Fuzz(args[0]));
        return 0;
    }
    catch (OsfError e) { Console.Error.WriteLine(e); return 1; }      // a refusal; an unhandled exception would leave a memory dump
}

int n = 0, fail = 0;
void Ok(bool good, string what) { Interlocked.Increment(ref n); if (!good) { Interlocked.Increment(ref fail); Console.WriteLine("FAIL " + what); } }
/// Reason of the refusal; null when nothing was refused. Any other exception fails the whole run.
string? Refusal(Action f) { try { f(); return null; } catch (OsfError e) { return e.Message; } }
async Task<bool> Throws<T>(Func<Task> f) where T : Exception { try { await f(); return false; } catch (T) { return true; } }
string DataFile(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "data", name));
string key = Osf.NewKey(), other = Osf.NewKey();
const string Altered = "wrong key or altered data";

var parts = new (string Name, Func<Task> Run)[] { ("known answers", Kat), ("data", Data), ("login", Login), ("transactions", Tx),
    ("link", Handshake), ("channel", Frames), ("meeting", Meetings), ("login by meeting", LoginByMeeting), ("storage planet", Storage), ("readme", ReadmeSame) };
await Task.WhenAll(parts.Select(p => Task.Run(async () =>
{
    try { await p.Run(); } catch (Exception e) { Ok(false, $"{p.Name}: {e}"); }
})));
Console.WriteLine($"{n} checks, {fail} failed");
return fail == 0 ? 0 : 1;

Task Kat()
{
    var kat = JsonDocument.Parse(DataFile("vectors.json")).RootElement;
    string S(JsonElement v, string f) => v.GetProperty(f).GetString()!;
    int Each(string group, Action<JsonElement, string> f)
    {
        var i = 0;
        foreach (var v in kat.GetProperty(group).EnumerateArray()) f(v, $"{group} {i++}");
        Ok(i > 0, group + " is empty");
        return i;
    }
    var total = Each("tags", (v, w) =>
    {
        var k = Key.Parse(S(v, "key"));
        var p = k.Planet();
        var t = v.GetProperty("t").GetInt64();
        Ok(k.Fingerprint() == S(v, "fingerprint"), "fingerprint " + w);
        Ok(new[] { p.Lon, p.Lat, p.Az, p.Wh, p.Wv }.Select(x => x.ToString("x16")).SequenceEqual(v.GetProperty("planet").EnumerateArray().Select(x => x.GetString())), "planet " + w);
        Ok(k.State(t) == S(v, "state") && Hex(k.StateKey(t)) == S(v, "stateKey"), "state " + w);
        Ok(Osf.Tag(k, t, S(v, "nonce"), S(v, "domain"), S(v, "aad")) == S(v, "tag"), "tag " + w);
        Ok(Osf.VerifyTag(k, t, S(v, "nonce"), S(v, "tag"), S(v, "domain"), S(v, "aad")), "verify " + w);
    });
    total += Each("boxes", (v, w) =>
    {
        var plain = Osf.Decrypt(S(v, "key"), S(v, "box"), S(v, "aad"));
        Ok(Hex(SHA256.HashData(plain)) == S(v, "plainSha256") && (v.GetProperty("plainHex").GetString() ?? Hex(plain)) == Hex(plain), w);
    });
    total += Each("signed", (v, w) => Ok(Osf.Verify(S(v, "key"), S(v, "data"), S(v, "token"), S(v, "purpose")), w));
    total += Each("tokens", (v, w) =>
    {
        var t = PlanetToken.Parse(S(v, "token"));
        Ok(t.Info() == S(v, "token") && t.Predict(v.GetProperty("t").GetInt64()) == S(v, "predict"), w);
    });
    total += Each("frames", (v, w) => Ok(Hex(Channel.Frame(UnHex(S(v, "dirKey")), PlanetToken.Parse(S(v, "token")), v.GetProperty("type").GetByte(),
        v.GetProperty("seq").GetInt64(), v.GetProperty("t").GetInt64(), UnHex(S(v, "dataHex")))) == S(v, "frame"), w));
    total += Each("tx", (v, w) => Ok(Osf.CanonicalTx(v.GetProperty("tx")) == S(v, "canonical"), w));
    Ok(kat.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.Array).Sum(p => p.Value.GetArrayLength()) == total, "a group of vectors was not tested");
    Console.WriteLine($"known answers: {total} vectors");
    return Task.CompletedTask;
}

Task Data()
{
    foreach (var m in new[] { "", "비밀 🌍", "\ufeffx", new string('z', 70_000) }) Ok(Osf.DecryptText(key, Osf.Encrypt(key, m, "a"), "a") == m, "text round trip");
    var raw = RandomNumberGenerator.GetBytes(100_000);
    Ok(Osf.Decrypt(key, Osf.Encrypt(key, raw)).AsSpan().SequenceEqual(raw), "bytes round trip");
    var box = Osf.Encrypt(key, "secret", "row 1");
    Ok(Refusal(() => Osf.Decrypt(other, box, "row 1")) == Altered, "wrong key");
    Files(key, other);
    Ok(Refusal(() => Osf.Decrypt(key, box, "row 2")) == Altered && Refusal(() => Osf.Decrypt(key, box)) == Altered, "wrong aad");
    for (var i = 0; i < box.Length; i++) foreach (var c in "0A.")
        if (box[i] != c) Ok(Refusal(() => Osf.Decrypt(key, box[..i] + c + box[(i + 1)..], "row 1")) is Altered or "malformed", $"altered char {i}");
    foreach (var bad in new[] { null, "", "osfe", "osfe...", box + "=", box + "\n", " " + box, box + ".x", "osfe.1.AAAAAAAAAAAAAAAAAAAAAA.AAAA" })
        Ok(Refusal(() => Osf.Decrypt(key, bad, "row 1")) == "malformed", "malformed box");

    var tok = Osf.Sign(key, "x");
    Ok(Osf.Verify(key, "x", tok) && Osf.Verify(key, "x"u8, tok), "sign");
    Ok(!Osf.Verify(key, "y", tok) && !Osf.Verify(other, "x", tok) && !Osf.Verify(key, "x", tok, "tx"), "sign: other data, key, purpose");
    for (var i = 0; i < tok.Length; i++) foreach (var c in "0A.")
        if (tok[i] != c) Ok(!Osf.Verify(key, "x", tok[..i] + c + tok[(i + 1)..]), $"altered token {i}");
    foreach (var bad in new[] { null, "", "osfs...", tok + "\n", tok + ".", tok.ToUpperInvariant() }) Ok(!Osf.Verify(key, "x", bad), "malformed token");
    tok = Osf.Sign(key, "x", now: 1_000_000);
    foreach (var (now, good) in new[] { (999_000L, true), (998_999, false), (1_005_000, true), (1_005_001, false) })
        Ok(Osf.Verify(key, "x", tok, maxAgeMs: 5000, now: now) == good, $"age at {now}");
    Ok(!Osf.Verify(key, "x", tok, maxAgeMs: 5000), "expired");
    Ok(!Osf.VerifyTag(key, -1, "n", "x") && !Osf.VerifyTag(key, 1L << 53, "n", "x") && !Osf.VerifyTag(key, 1, "a|b", "x") && !Osf.VerifyTag(key, 1, "n", null), "bad tag input");
    foreach (var f in new Action[] { () => Osf.Tag(key, 1, "n", "A"), () => Osf.Tag(key, 1, "n", ""), () => Osf.Tag(key, 1, "n\n"), () => Osf.Tag(key, -1, "n"), () => Osf.Sign(key, "x", "a|b") })
        try { f(); Ok(false, "bad argument accepted"); } catch (ArgumentException) { Ok(true, ""); }

    var locked = Osf.LockKey(key, "비번");
    Ok(Osf.UnlockKey(locked, "비번") == key, "password");
    Ok(Refusal(() => Osf.UnlockKey(locked, "비밀")) == "wrong password or altered data", "wrong password");
    Ok(Refusal(() => Osf.UnlockKey(locked.Replace("600000", "1"), "비번")) == "malformed" && Refusal(() => Osf.UnlockKey(null, "")) == "malformed", "malformed lock");

    // The secret must not appear in any text the library produces about a key.
    var seed = key[16..];
    Ok(!Key.Parse(key).ToString().Contains(seed) && !JsonSerializer.Serialize(Key.Parse(key)).Contains(seed), "key text hidden");
    foreach (var bad in new[] { null, "", key[..^1], key + "A", key + "\n", key[5..], "osfk_" + new string('_', 54) })
        try { Osf.Encrypt(bad!, "x"); Ok(false, "bad key accepted"); }
        catch (InvalidKey e) { Ok(!e.ToString().Contains(seed[..20]), "bad key"); }
    return Task.CompletedTask;
}

async Task Login()
{
    var store = new MemoryStore();
    string master = Osf.NewKey();
    var srv = new LoginServer(master, store);
    var uk = await srv.EnrollAsync("이순신");
    var cl = new LoginClient("이순신", uk);
    async Task<LoginAnswer> Fresh(LoginServer s) => cl.Answer(await s.ChallengeAsync(cl.Start()));

    var a = await Fresh(srv);
    var both = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(() => srv.LoginAsync(a))));
    var session = both.SingleOrDefault(x => x != null);
    Ok(session != null && await srv.WhoamiAsync(session) == "이순신", "one of twenty equal answers logs in");
    Ok(await srv.LoginAsync(a) == null, "replayed answer");
    Ok(await Throws<AlreadyEnrolled>(() => srv.EnrollAsync("이순신")), "takeover");
    var named = new LoginServer(Key.Parse(Osf.NewKey()), site: "https://example.com");
    foreach (var bad in new[] { null!, "", "a|b", "a\nb", new string('x', 129), "\ud800", "\udc00a", "https://example.com" })
        Ok(await Throws<ArgumentException>(() => named.EnrollAsync(bad)), "a name that could not log in");
    Ok(await named.EnrollAsync(string.Concat(Enumerable.Repeat("\U0001F511", 128))) != null, "128 characters");
    Ok(await srv.IsEnrolledAsync("이순신") && !await srv.IsEnrolledAsync("김좌진"), "enrolled");

    foreach (var change in new Func<LoginAnswer, LoginAnswer?>[] { _ => null, x => x with { Id = null! }, x => x with { Id = "q" }, x => x with { Tag = null! },
        x => x with { Tag = new string('0', 64) }, x => x with { Time = x.Time + 1 }, x => x with { Time = x.Time - 1 }, x => x with { Time = long.MinValue }, x => x with { Time = long.MaxValue } })
        Ok(await srv.LoginAsync(change(await Fresh(srv))) == null, "altered answer");
    a = await Fresh(srv);
    Ok(await srv.LoginAsync(a with { Tag = "x" }) == null && await srv.LoginAsync(a) == null, "a failed try uses up the challenge");
    Ok(await new LoginServer(master, store, deltaMs: 5000).LoginAsync(await Fresh(srv)) != null, "store shared by two servers");
    var strict = new LoginServer(master, store, deltaMs: 20);
    a = await Fresh(strict);
    await Task.Delay(100);
    Ok(await strict.LoginAsync(a) == null, "late answer");
    var brief = new LoginServer(master, store, sessionTtlMs: 200);
    var s2 = await brief.LoginAsync(await Fresh(brief));
    Ok(s2 != null, "short session");
    await Task.Delay(300);
    Ok(await brief.WhoamiAsync(s2) == null, "session ended");

    var fake = new LoginServer(Osf.NewKey());
    Ok(await Throws<ServerNotAuthentic>(() => Fresh(fake)), "server without the user's key");
    var h = await srv.ChallengeAsync(cl.Start());
    cl.Start();
    Ok(await Throws<ServerNotAuthentic>(() => Task.FromResult(cl.Answer(h))), "old challenge");
    Ok(await Throws<OsfError>(() => Task.FromResult(cl.Answer(h))), "answer without start");
    foreach (var bad in new[] { null, h with { Id = null! }, h with { Nonce = "x" }, h with { Time = -1 }, h with { Proof = null! } })
    { cl.Start(); Ok(await Throws<ServerNotAuthentic>(() => Task.FromResult(cl.Answer(bad))), "malformed challenge"); }
    var nonce = new string('a', 64);
    foreach (var (u, cn) in new[] { (null, nonce), ("", nonce), (new string('x', 257), nonce), ("이순신", "x"), ("이순신", null), ("이순신", nonce.ToUpperInvariant()) })
        Ok(await Throws<Rejected>(() => srv.ChallengeAsync(u, cn)), "malformed hello");
    Ok((await srv.ChallengeAsync("김좌진", nonce)).Proof.Length == 64, "unknown user looks the same");
    Ok(await srv.LoginAsync(new LoginClient("이순신", other).Start() is var o ? new LoginAnswer((await srv.ChallengeAsync(o)).Id, 0, "x") : null) == null, "wrong user key");
    Ok(await Throws<Rejected>(() => new LoginServer(other, store).ChallengeAsync("이순신", nonce)), "wrong master key");

    // a site that forwards every message between the user and the real server
    var home = new LoginServer(master, store, site: "https://bank.example");
    async Task<string?> Via(string at) { var c = new LoginClient("이순신", uk, at); return await home.LoginAsync(c.Answer(await home.ChallengeAsync(c.Start()))); }
    Ok(await Via("https://bank.example") != null, "login bound to its site");
    foreach (var at in new[] { "https://bank.example.evil.example", "http://bank.example", "" }) Ok(await Throws<ServerNotAuthentic>(() => Via(at)), "relayed login");

    // over HTTP, with JSON on the wire
    srv = new LoginServer(master, store, site: "http://osf.test");
    using var http = new HttpClient(new Wire(async (path, json) => path == "/challenge"
        ? JsonSerializer.Serialize(await srv.ChallengeAsync(JsonSerializer.Deserialize<LoginHello>(json)))
        : await srv.LoginAsync(JsonSerializer.Deserialize<LoginAnswer>(json)) is { } t ? JsonSerializer.Serialize(new { session = t }) : null));
    var r = await cl.LoginAsync(http, "http://osf.test/challenge", "http://osf.test/login");
    Ok(await srv.WhoamiAsync(r.GetProperty("session").GetString()) == "이순신", "login over HTTP");
    Ok(await Throws<ServerNotAuthentic>(() => new LoginClient("이순신", other).LoginAsync(http, "http://osf.test/challenge", "http://osf.test/login")), "HTTP with a wrong key");
    Ok(await Throws<Rejected>(() => cl.LoginAsync(http, "http://osf.test/challenge", "http://osf.test/refuse")), "HTTP refusal");
    Ok(await Throws<ServerNotAuthentic>(() => cl.LoginAsync(http, "http://evil.test/challenge", "http://evil.test/login")), "relay over HTTP");
    Ok(await srv.WhoamiAsync((await cl.LoginAsync(http, "HTTP://OSF.test:80/challenge", "http://osf.test/login")).GetProperty("session").GetString()) == "이순신", "origin is normalized");

    srv = new LoginServer(master, store);
    Ok(await srv.LogoutAsync(session) && await srv.WhoamiAsync(session) == null && !await srv.LogoutAsync(session) && !await srv.LogoutAsync("x"), "logout");
    Ok(await srv.LogoutEverywhereAsync("이순신") >= 2 && await srv.LogoutEverywhereAsync("이순신") == 0, "logout everywhere");
    a = await Fresh(srv);
    await srv.RemoveAsync("이순신");
    Ok(await srv.LoginAsync(a) == null && !await srv.IsEnrolledAsync("이순신"), "removed user");

    // a new key comes in one step, and a login with the old key that is under way at that moment leaves no session
    var hook = new HookStore();
    var rs = new LoginServer(master, hook);
    var k1 = await rs.EnrollAsync("이순신");
    async Task<string?> With(string k) { var c = new LoginClient("이순신", k); return await rs.LoginAsync(c.Answer(await rs.ChallengeAsync(c.Start()))); }
    var t1 = await With(k1);
    var k2 = await rs.ReplaceKeyAsync("이순신");
    Ok(await rs.WhoamiAsync(t1) == null && await rs.WhoamiAsync(await With(k2)) == "이순신", "replace key");
    Ok(await Throws<ServerNotAuthentic>(() => With(k1)), "old key after replacing it");
    Ok(await Throws<ArgumentException>(() => rs.ReplaceKeyAsync("김좌진")) && !await rs.IsEnrolledAsync("김좌진"), "replace key of an unknown user");
    hook.Before = () => rs.ReplaceKeyAsync("이순신");
    Ok(await With(k2) == null && hook.Id != null && await hook.GetAsync("sess", hook.Id) == null, "key replaced during a login");
    Ok(await store.AddAsync("k", "1", "v", 500) && !await store.AddAsync("k", "1", "v"), "add once");
    await Task.Delay(700);
    Ok(await store.GetAsync("k", "1") == null && await store.AddAsync("k", "1", "w") && await store.TakeAsync("k", "1") == "w" && await store.TakeAsync("k", "1") == null, "expiry and take");
}

async Task Tx()
{
    var v = new TxVerifier();
    var s = Osf.SignTx(key, new { to = "김좌진", amount = 5 });
    var same = new Dictionary<string, object?> { ["amount"] = 5L, ["to"] = "김좌진" };
    Ok(!await v.AcceptAsync(key, new { to = "김좌진", amount = 6 }, s) && !await v.AcceptAsync(other, same, s) && !await v.AcceptAsync(key, same, null), "altered transaction");
    var all = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(() => v.AcceptAsync(key, same, s))));
    Ok(all.Count(x => x) == 1 && !await v.AcceptAsync(key, JsonNode.Parse("""{"to":"김좌진","amount":5}"""), s), "transaction counts once");
    Ok(!await v.AcceptAsync(key, same, Osf.Sign(key, Osf.CanonicalTx(same), "tx", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - 61_000)), "old transaction");
    Ok(!await v.AcceptAsync(key, same, Osf.Sign(key, Osf.CanonicalTx(same))), "other purpose");
    var text = "\u0001\u001f\b\f\n\r\t\"\\/<>&+'\u007f\u2028🌍é";
    Ok(Osf.CanonicalTx(text) == "\"\\u0001\\u001f\\b\\f\\n\\r\\t\\\"\\\\/<>&+'\u007f\u2028🌍é\"", "escapes");
    Ok(Osf.CanonicalTx(new Dictionary<string, int> { ["😀"] = 1, ["\uffee"] = 2, ["b"] = 3, ["B"] = 4 }) == "{\"B\":4,\"b\":3,\"\uffee\":2,\"😀\":1}", "code point order");
    Ok(Osf.CanonicalTx(new object?[] { null, true, false, -9007199254740991, Array.Empty<int>(), new { } }) == "[null,true,false,-9007199254740991,[],{}]", "values");
    var culture = (CultureInfo)CultureInfo.InvariantCulture.Clone();
    culture.NumberFormat.NegativeSign = "\u2212";
    CultureInfo.CurrentCulture = culture;
    Ok(Osf.CanonicalTx(new { a = -5 }) == "{\"a\":-5}", "independent of the system language");
    foreach (var bad in new object[] { 0.5, 1e300, 9007199254740992, new { a = 1.5m }, JsonDocument.Parse("""{"a":1,"a":2}""").RootElement, JsonDocument.Parse("""["\ud800"]""").RootElement })
        try { Osf.CanonicalTx(bad); Ok(false, "accepted " + bad); } catch (ArgumentException) { Ok(true, ""); }
    // a tuple, a class, bytes, half a surrogate pair, names that are not text: refused, never signed without a part of the contents
    foreach (var bad in new object[] { (1, 2), new Uri("http://a.test"), DateTime.UnixEpoch, new byte[] { 1 }, new ArraySegment<byte>([1, 2]), "\ud800", new { a = "\udc00" }, new Dictionary<int, int> { [1] = 2 }, 0.5m, double.NaN,
        JsonNode.Parse("{\"a\":\"\\ud800\"}")!, JsonNode.Parse(string.Concat(Enumerable.Repeat("[", 60)) + "1.5" + string.Concat(Enumerable.Repeat("]", 60)))!, new JsonObject { ["a"] = JsonValue.Create((1, 2)) }, new Own { 1 },
        new System.Collections.Specialized.NameValueCollection { ["amount"] = "500" }, new System.Net.WebHeaderCollection { ["amount"] = "500" }, System.Web.HttpUtility.ParseQueryString("amount=500"),
        System.Xml.Linq.XElement.Parse("<pay><to>x</to></pay>"), new[] { 1, 2 }.GroupBy(x => x % 2), new[] { 1, 2 }.ToLookup(x => x % 2), new int[2, 2] })
    {
        try { Osf.CanonicalTx(bad); Ok(false, "accepted " + bad.GetType()); } catch (ArgumentException) { Ok(true, ""); }
        Ok(!await v.AcceptAsync(key, bad, s), "not a transaction");
    }
    Ok(Osf.CanonicalTx(new { a = 5.0, b = 7m, c = JsonNode.Parse("[1,null]") }) == "{\"a\":5,\"b\":7,\"c\":[1,null]}", "whole numbers and JSON nodes");
    Ok(Osf.CanonicalTx(new { a = Enumerable.Range(0, 2).Select(i => i), b = new JsonObject { ["y"] = 2, ["x"] = JsonValue.Create("t") } }) == "{\"a\":[0,1],\"b\":{\"x\":\"t\",\"y\":2}}" && !Osf.Verify(key, "\ud800", s), "nodes made in code");
    static IEnumerable<int> Two() { yield return 1; yield return 2; }
    IDictionary<string, object?> expando = new System.Dynamic.ExpandoObject(); expando["z"] = 1;
    IReadOnlyList<int> made = [1, 2]; IEnumerable<string> words = ["a", "b"];
    Ok(Osf.CanonicalTx(new { a = made, b = words, c = Two(), d = new HashSet<int> { 1 }, e = new System.Collections.ObjectModel.ReadOnlyCollection<int>([3]), f = new[] { 2, 1 }.Order(), g = Array.Empty<int>(), h = new System.Collections.Hashtable { ["x"] = 1 },
        i = System.Collections.Immutable.ImmutableArray.Create(1), j = new Dictionary<string, int> { ["k"] = 1 }.Keys, k = expando, l = new ArraySegment<int>([1, 2, 3], 1, 1) }) == """{"a":[1,2],"b":["a","b"],"c":[1,2],"d":[1],"e":[3],"f":[1,2],"g":[],"h":{"x":1},"i":[1],"j":["k"],"k":{"z":1},"l":[2]}""", "collections of .NET and of the compiler");
    foreach (var make in new Func<object>[] { () => Link.Connect(key, "a", "b", maxRttMs: double.NaN), () => Link.Accept(key, "a", "b", maxRttMs: -1), () => Meeting.Request(key, "a", "b", "x", "", idleMs: -1), () => Meeting.Accept(key, "a", "b", ["x"], idleMs: long.MaxValue), () => new TxVerifier(maxAgeMs: long.MaxValue), () => new TxVerifier(maxAgeMs: -1), () => new LoginServer(key, sessionTtlMs: long.MaxValue), () => Link.Connect(key, "a", "b", activeMs: long.MaxValue) })
        try { make(); Ok(false, "bad time"); } catch (ArgumentOutOfRangeException) { Ok(true, ""); }
    Ok(await Throws<Rejected>(() => Task.FromResult(Osf.DecryptText(key, Osf.Encrypt(key, new byte[] { 0xff })))), "bytes as text");
}

(Link B, Link A) Pair(long deltaMs = 60_000, long activeMs = 3600_000) =>
    (Link.Connect(key, "이순신-1", "기지", deltaMs, activeMs), Link.Accept(key, "기지", "이순신-1", deltaMs, activeMs));
/// Runs the handshake; `edit` may replace message 1 to 6.
(Channel B, Channel A) Run((Link B, Link A) p, Func<int, byte[], byte[]>? edit = null)
{
    var m = p.B.Hello();
    for (var i = 1; m != null; i++) m = (i % 2 == 1 ? p.A : p.B).Step(edit?.Invoke(i, m) ?? m);
    return (p.B.Channel!, p.A.Channel!);
}

Task Handshake()
{
    for (var i = 0; i < 20; i++)
    {
        var p = Pair();
        var (b, a) = Run(p);
        Ok(b.Session == a.Session && a.OpenText(b.Seal("명령")) == "명령" && b.OpenText(a.Seal("ok")) == "ok" && p.B.RttMs >= 0 && a.DeltaMs == b.DeltaMs && Math.Abs(b.Expires - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()) <= 3_700_000, "handshake");
        Ok(Math.Abs(a.Time() - b.Time()) < 500, "same link time");
    }
    for (var i = 1; i <= 6; i++)
    {
        foreach (var where in new[] { 0.0, 0.3, 0.5, 0.9, 1 })                    // one changed bit anywhere
            Ok(Refusal(() => Run(Pair(), (j, m) => { if (j == i) m[(int)((m.Length - 1) * where)] ^= 1; return m; })) != null, $"altered message {i}");
        foreach (var junk in new[] { "", "null", "5", "[]", "{}", "{\"m\":5,\"tag\":[],\"box\":{}}", "{\"m\":\"1|\",\"tag\":\"\",\"box\":\"\"}", "\ufeff", "zz", "00" })
            Ok(Refusal(() => Run(Pair(), (j, m) => j == i ? Encoding.UTF8.GetBytes(junk) : m)) is "malformed" or "handshake failed", $"junk as message {i}");
        Ok(Refusal(() => Run(Pair(), (j, m) => j == i ? [0xff, 0xfe] : m)) != null, "not UTF-8");
        // a message of another handshake with the same key
        var old = new List<byte[]>();
        Run(Pair(), (_, m) => { old.Add(m); return m; });
        if (i > 1) Ok(Refusal(() => Run(Pair(), (j, m) => j == i ? old[j - 1] : m)) != null, $"message {i} of an old handshake");
        else Ok(Refusal(() => Run(Pair(), (j, m) => j != 2 ? old[j - 1] : m)) != null, "replayed request leads nowhere");
        // the previous message again, instead of the next one (repeated or out of order)
        if (i > 1) { byte[]? prev = null; Ok(Refusal(() => Run(Pair(), (j, m) => { var r = j == i ? prev! : m; prev = m; return r; })) != null, $"message {i - 1} in place of {i}"); }
    }
    var q = Pair();
    var hello = q.B.Hello();
    q.A.Step(hello);
    Ok(Refusal(() => q.A.Step(hello)) != null && Refusal(() => q.A.Step(hello)) == "handshake already failed" && q.A.Channel == null, "repeated request ends the handshake");
    Ok(Refusal(() => q.B.Hello()) != null, "second hello");
    q = Pair(); Run(q);
    Ok(Refusal(() => q.B.Step(hello)) == "unexpected message" && q.B.Channel!.Seal("x").Length > 0, "message after the end");
    q = Pair();
    var m2 = q.A.Step(q.B.Hello())!;
    var start = typeof(Link).GetField("_start", BindingFlags.NonPublic | BindingFlags.Instance)!;
    start.SetValue(q.B, (double)start.GetValue(q.B)! - 30_001);
    Ok(Refusal(() => q.B.Step(m2)) == "handshake took too long", "a lost message ends the handshake after 30 s");
    Ok(Refusal(() => Link.Accept(other, "b", "a").Step(Link.Connect(key, "a", "b").Hello())) == "request not authentic", "wrong key");
    Ok(Refusal(() => Link.Accept(key, "b", "c").Step(Link.Connect(key, "a", "b").Hello())) == "wrong suite or identity", "wrong peer");
    Ok(Refusal(() => Link.Accept(key, "a", "b").Step(Link.Connect(key, "a", "b").Hello())) == "wrong suite or identity", "reflected request");
    Ok(Refusal(() => Run((Link.Connect(key, "a", "b", maxRttMs: 0), Link.Accept(key, "b", "a")))) == "round trip too long (possible relay)", "round trip limit");
    byte[] Request(string suite, string pk)
    {
        string cn = new('a', 64), m = $"1|{suite}|b|a|{cn}|5|{pk}";
        return JsonSerializer.SerializeToUtf8Bytes(new { m, tag = Osf.Tag(key, 5, cn, "link1", Hex(SHA256.HashData(Encoding.UTF8.GetBytes(m)))) });
    }
    Ok(Link.Accept(key, "b", "a").Step(Request("X25519", "09" + new string('0', 62))) != null, "request made by hand");
    Ok(Refusal(() => Link.Accept(key, "b", "a").Step(Request("X25519", new string('0', 64)))) == "malformed", "low-order point");
    Ok(Refusal(() => Link.Accept(key, "b", "a").Step(Request("X25519MLKEM768", "09" + new string('0', 62)))) == "wrong suite or identity", "other suite");
    foreach (var (me, peer) in new[] { ("a", "a"), ("", "b"), ("a|", "b"), ("a", "b\n"), (new string('x', 129), "b") })
        try { Link.Connect(key, me, peer); Ok(false, "bad id accepted"); } catch (ArgumentException) { Ok(true, ""); }
    return Task.CompletedTask;
}

async Task Frames()
{
    var (b, a) = Run(Pair());
    var frames = Enumerable.Range(0, 3000).Select(i => a.Seal("m" + i, (byte)i)).ToArray();
    var good = true;
    for (var i = 0; i < 3000; i++) if (i % 5 != 0) { var (type, data) = b.OpenTyped(frames[i]); good &= type == (byte)i && Encoding.UTF8.GetString(data) == "m" + i; }
    Ok(good, "every fifth frame lost");
    Ok(Refusal(() => b.Open(frames[2999])) == "replay" && Refusal(() => b.Open(frames[2001])) == "replay", "replay");
    Ok(b.OpenText(frames[2000]) == "m2000" && Refusal(() => b.Open(frames[2000])) == "replay", "late frame inside the window, once");
    Ok(Refusal(() => b.Open(frames[1975])) == "replay" && b.OpenText(frames[1980]) == "m1980", "edge of the window");      // 2999 - 1024 = 1975
    Ok(Refusal(() => a.Open(a.Seal("x"))) == "forged", "reflection");
    Ok(Refusal(() => Run(Pair()).B.Open(a.Seal("x"))) == "forged", "frame of another channel");

    (b, a) = Run(Pair());
    var mixed = Enumerable.Range(0, 1000).Select(i => (i, f: a.Seal("m" + i))).OrderBy(_ => Random.Shared.Next()).ToArray();
    Ok(mixed.All(x => b.OpenText(x.f) == "m" + x.i), "random order");
    Ok(mixed.All(x => Refusal(() => b.Open(x.f)) == "replay"), "all replayed");
    var one = a.Seal("once");
    for (var i = 0; i < one.Length; i++)
    {
        var bad = (byte[])one.Clone();
        bad[i] ^= 1;
        Ok(Refusal(() => b.Open(bad)) is "malformed" or "stale" or "replay" or "forged", $"altered byte {i}");
    }
    for (var i = 0; i < one.Length; i++) Ok(Refusal(() => b.Open(one.AsSpan(0, i))) is "malformed" or "forged", "cut frame");
    var opened = 0;
    Parallel.For(0, 50, _ => { if (Refusal(() => b.Open(one)) == null) Interlocked.Increment(ref opened); });
    Ok(opened == 1, "one of fifty concurrent copies opens");
    var sent = new System.Collections.Concurrent.ConcurrentBag<byte[]>();
    Parallel.For(0, 200, _ => sent.Add(a.Seal("p")));
    Ok(sent.All(f => b.OpenText(f) == "p"), "concurrent senders");
    Ok(b.Open(a.Seal([])).Length == 0, "empty message");
    a.Close();
    Ok(Refusal(() => a.Seal("x")) == "channel expired: make a new link" && Refusal(() => a.Open(b.Seal("x"))) == "expired", "closed");

    (b, a) = Run(Pair(deltaMs: 100));
    one = a.Seal("x");
    await Task.Delay(400);
    Ok(Refusal(() => b.Open(one)) == "stale", "stale");
    (b, a) = Run(Pair(activeMs: 1000));
    one = a.Seal("x");
    await Task.Delay(1300);
    Ok(Refusal(() => b.Open(one)) == "expired" && Refusal(() => a.Seal("x")) != null, "expired");
}

/// Passes messages back and forth until there is none left; `log` collects them.
(Meeting B, Meeting A) Meet(Meeting b, Meeting a, List<byte[]>? log = null)
{
    var m = b.Start();
    for (var turn = a; m != null; turn = turn == a ? b : a) { log?.Add(m); m = turn.Step(m); }
    return (b, a);
}
(Meeting B, Meeting A) Both(string act = "대화", string data = "", string who = "이순신", string at = "김좌진", long? idleMs = 60_000, long deltaMs = 60_000, long activeMs = 3600_000) =>
    Meet(Meeting.Request(key, who, at, act, data, idleMs, deltaMs, activeMs), Meeting.Accept(key, at, who, [act], idleMs, deltaMs, activeMs));
static object? Field(object o, string name) => o.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(o);

async Task LoginByMeeting()
{
    const string site = "https://bank.example";
    var hook = new HookStore();
    var s = new LoginServer(Osf.NewKey(), hook, site: site);
    string user = "이순신", longest = string.Concat(Enumerable.Repeat("가", 128)), k = await s.EnrollAsync(user), kl = await s.EnrollAsync(longest);
    // one whole act; the session it gives, or null
    async Task<string?> Act(string? withKey = null, string who = "이순신", string at = site, string act = "login", string[]? acts = null)
    {
        var (b, a) = Meet(Meeting.Request(withKey ?? k, who, at, act), await s.MeetAsync(who, acts));
        Ok(await s.HoldsAsync(a), "holds");
        var t = await s.SessionAsync(a);
        b.Hear(a.Finish());
        Ok(!a.Alive && !b.Alive && !await s.HoldsAsync(a) && await s.SessionAsync(a) == null, "nothing after the end");
        return t;
    }
    async Task<string?> Why(Func<Task> f) { try { await f(); return null; } catch (Rejected e) { return e.Reason; } }
    Ok(await s.WhoamiAsync(await Act()) == user, "login by meeting");
    Ok(await s.WhoamiAsync(await Act(kl, longest)) == longest, "longest name");
    Ok(await Act(act: "transfer", acts: ["login", "transfer"]) == null, "another act gives no session");
    Ok(await Why(() => Act(Osf.NewKey())) == "request not authentic" && await Why(() => Act(who: "김좌진")) == "request not authentic", "wrong key and unknown user look the same");
    Ok(await Why(() => Act(at: "https://evil.example")) == "wrong suite or identity", "made for another site");
    Ok(await Why(() => Act(act: "transfer")) == "act not allowed", "act not allowed");
    foreach (var bad in new[] { null, "", "a|b", "a\nb", new string('x', 129), "\ud800", site }) Ok(await Why(() => s.MeetAsync(bad)) == "malformed", "name " + bad);
    Ok(await Throws<OsfError>(() => new LoginServer(Osf.NewKey()).MeetAsync(user)), "server without a site");
    var plain = Both().A;
    var early = await s.MeetAsync(user);
    foreach (var m in new[] { plain, early }) Ok(!await s.HoldsAsync(m) && await s.SessionAsync(m) == null, "not a meeting of this server, or not met yet");

    // an act begun with the old key must not be carried out after the key was replaced or the user removed
    var old = Meet(Meeting.Request(k, user, site, "transfer"), await s.MeetAsync(user, ["transfer"])).A;
    Ok(await s.HoldsAsync(old), "holds before the key is replaced");
    k = await s.ReplaceKeyAsync(user);
    Ok(!await s.HoldsAsync(old) && old.Alive, "does not hold with the old key");
    hook.Before = () => s.ReplaceKeyAsync(user);
    Ok(await Act() == null && hook.Id != null && await hook.GetAsync("sess", hook.Id) == null, "key replaced while the session is stored");
    hook.Before = null;
    k = await s.ReplaceKeyAsync(user);
    var gone = Meet(Meeting.Request(k, user, site, "login"), await s.MeetAsync(user)).A;
    await s.RemoveAsync(user);
    Ok(!await s.HoldsAsync(gone) && await s.SessionAsync(gone) == null, "removed user");
}

async Task Storage()
{
    const int piece = 1 << 20, box = piece + 16;
    const string why = "wrong key, altered or truncated file", gone = "the planet is gone";
    string k = Osf.NewKey();
    byte[] Packed(StoragePlanet p, byte[] data)
    {
        var o = new MemoryStream();
        Ok(p.Pack(new MemoryStream(data), o) == data.Length, "packed length");
        return o.ToArray();
    }
    // a meeting about the file, and a function that reads one piece
    (Func<long, byte[]> Read, Visitor V, Meeting A) Visit(StoragePlanet p, byte[] file, string who = "ET", string? withKey = null)
    {
        var v = new Visitor(new MemoryStream(file));
        var (b, a) = Meet(v.Meeting(withKey ?? k, who, "이순신"), p.Meeting(k, "이순신"));
        return (i => v.Read(b, i, p.Answer(a, v.Ask(b, i))), v, a);
    }
    byte[] data = [];
    foreach (var size in new[] { 0, 1, piece - 1, piece, piece + 1, 2 * piece, 2 * piece + 1234 })
    {
        data = RandomNumberGenerator.GetBytes(size);
        var (p, all) = (new StoragePlanet(size, 60_000, "ET"), new MemoryStream());
        var (read, v, _) = Visit(p, Packed(p, data));
        for (var i = 0; i < v.Pieces; i++) all.Write(read(i));
        Ok(all.ToArray().AsSpan().SequenceEqual(data) && v.Id.SequenceEqual(p.Id) && v.Pieces == Math.Max(1, (size + piece - 1) / piece), $"stored {size}");
        foreach (var i in new[] { -1, v.Pieces }) try { read(i); Ok(false, "no such piece"); } catch (ArgumentOutOfRangeException) { Ok(true, ""); }
    }
    StoragePlanet planet = new(data.Length, 60_000, "ET"), other = new(1, 60_000, "ET");
    var file = Packed(planet, data);
    Ok(Refusal(() => Visit(planet, file, "김좌진")) == "wrong suite or identity" && Refusal(() => Visit(planet, file, "ET", Osf.NewKey())) == "request not authentic", "only the recipient");
    // the id may be public: another partner of the owner must not get the keys, nor the recipient those of another planet
    foreach (var (who, act, id, n) in new[] { ("김좌진", StoragePlanet.Act, planet.Id, 8), ("ET", "열기", planet.Id, 8), ("ET", StoragePlanet.Act, other.Id, 8), ("ET", StoragePlanet.Act, planet.Id, 7) })
    {
        var (b, a) = Meet(Meeting.Request(k, who, "이순신", act, id), Meeting.Accept(k, "이순신", who, [act]));
        Ok(Refusal(() => planet.Answer(a, b.Say(new byte[n]))) == "malformed" && !a.Alive, "wrong question by " + who);
    }
    var altered = (byte[])file.Clone();
    altered[100] ^= 1;
    byte[] swapped = [.. file[..24], .. file[(24 + box)..(24 + 2 * box)], .. file[24..(24 + box)], .. file[(24 + 2 * box)..]];
    foreach (var (bad, i) in new[] { (altered, 0), (swapped, 0), (file[..(24 + 2 * box)], 1), (file[..^1], 2), ([.. file, 0], 2), (file[..24], 0) })
        Ok(Refusal(() => Visit(planet, bad).Read(i)) == why, $"damaged file, piece {i}");
    foreach (var bad in new[] { [], file[..23], new byte[100] }) Ok(Refusal(() => new Visitor(new MemoryStream(bad))) == "not a storage planet", "format");

    var text = planet.Save(k);
    var copy = StoragePlanet.Load(k, text);
    var second = Visit(copy, file);
    Ok(second.Read(2).SequenceEqual(data[(2 * piece)..]) && (copy.Size, copy.Recipient, copy.EndsMs) == (planet.Size, "ET", planet.EndsMs), "saved and loaded");
    Ok(Refusal(() => StoragePlanet.Load(Osf.NewKey(), text)) != null, "loaded with another key");
    var seed = (byte[])Field(copy, "_seed")!;
    copy.End();
    Ok(Refusal(() => second.Read(0)) == gone && !second.A.Alive && !copy.Alive && seed.All(x => x == 0) && Refusal(() => copy.Save(k)) == gone, "ended early");
    foreach (var (f, message) in new (Action, string)[] { (() => Packed(planet, data), "the planet is already loaded"), (() => Packed(new(3, 1000, "ET"), new byte[4]), "the planet is too small for this data"),
                 (() => other.Save(k), "load the planet with Pack before saving it") })
        try { f(); Ok(false, message); } catch (OsfError e) { Ok(e.Message == message, e.Message); }
    foreach (var f in new Action[] { () => _ = new StoragePlanet(-1, 1, "ET"), () => _ = new StoragePlanet(1, 0, "ET"), () => _ = new StoragePlanet(1, 1, ""), () => _ = new StoragePlanet(1, 1, "a|b"), () => _ = new StoragePlanet(1L << 53, 1, "ET") })
        try { f(); Ok(false, "bad planet"); } catch (ArgumentException) { Ok(true, ""); }

    var slow = new StoragePlanet(1, 60_000, "ET");
    SetField(slow, "_end", 0.0);
    Ok(!slow.Alive, "the clock was set back during its life");
    var brief = new StoragePlanet(1, 1500, "ET");
    var visit = Visit(brief, Packed(brief, [7]));
    text = brief.Save(k);
    Ok(visit.Read(0)[0] == 7, "before the end of its life");
    await Task.Delay(1600);
    Ok(Refusal(() => visit.Read(0)) == gone && Refusal(() => StoragePlanet.Load(k, text)) == gone, "after its life");

    var space = new Space(100);
    var big = space.Create(60, 60_000, "ET");
    try { space.Create(41, 1000, "ET"); Ok(false, "space"); } catch (OsfError) { Ok(space.Free == 40, "40 bytes free"); }
    big.End();
    Ok(space.Free == 100 && Math.Round(new StoragePlanet(100_000_000_000_000, 1, "ET").Radius) == 28794, "space given back, radius");
}

Task Meetings()
{
    const string gone = "the planets are gone", early = "the planets have not met yet";
    // every act has its own two planets
    var k2 = Osf.NewKey();
    var ms = new[] { Meet(Meeting.Request(k2, "이순신", "김좌진", "대화"), Meeting.Accept(k2, "김좌진", "이순신", ["대화"])), Both("열기", at: "정문"), Both("열기", at: "정문") };
    Ok(ms.All(p => p.A.Planets != null && p.A.Planets == p.B.Planets && p.A.Ready && p.B.Ready && p.A.Alive && p.B.Alive), "both sides ready with the same planets");
    Ok(ms.SelectMany(p => new[] { p.B.Planets!.Value.Accepting, p.B.Planets.Value.Requesting }).Distinct().Count() == 6, "planets of their own");
    var f = ms[1].B.Say("x");
    foreach (var o in new[] { ms[0].A, ms[2].A }) Ok(Refusal(() => o.Hear(f)) == "forged" && o.Alive, "frame of another meeting");
    Ok(ms[1].A.HearText(f) == "x" && Refusal(() => ms[1].A.Hear(f)) == "replay" && ms[1].A.Alive, "repeated frame does not end it");

    // one use
    var (b, a) = Both("송금", "{\"amount\":500}", at: "은행");
    Ok(a.Act == "송금" && Encoding.UTF8.GetString(a.Data) == "{\"amount\":500}", "act and data");
    var spare = b.Say("again");
    var done = a.Finish("완료");
    Ok(!a.Alive && b.Alive && b.HearText(done) == "완료" && !b.Alive, "final frame ends both sides");
    foreach (var use in new Action[] { () => a.Hear(spare), () => b.Hear(done), () => b.Say("x"), () => a.Finish(), () => b.Step([]), () => a.Step(spare), () => b.Start() })
        try { use(); Ok(false, "used after the end"); } catch (Rejected e) { Ok(e.Reason == gone, "after the end: " + e.Reason); }
    a.End();
    Ok(!a.Alive, "ending twice");

    // nothing is kept after the end
    foreach (var how in new Action<Meeting, Meeting>[] { (x, y) => x.Hear(y.Finish()), (x, y) => { x.End(); y.End(); } })
    {
        (b, a) = Both();
        var kept = new[] { a, b }.Select(m => (M: m, C: (Channel)Field(m, "_ch")!)).Select(x => (x.M, x.C, Tk: (byte[])Field(x.C, "_tk")!, Rk: (byte[])Field(x.C, "_rk")!)).ToArray();
        Ok(kept.All(x => x.Tk.Any(v => v != 0) && x.Rk.Any(v => v != 0) && Field(x.C, "_tt") != null && Field(x.C, "_rt") != null), "keys and planets while it lasts");
        how(b, a);
        Ok(kept.All(x => Field(x.M, "_link") == null && Field(x.M, "_ch") == null && new[] { "_tk", "_rk", "_tt", "_rt" }.All(n => Field(x.C, n) == null)), "references dropped");
        Ok(kept.All(x => x.Tk.Concat(x.Rk).All(v => v == 0)), "keys overwritten");
    }
    var half = Meeting.Request(key, "b", "a", "x");
    half.Start();
    var secrets = Field(Field(half, "_link")!, "_s")!;
    var priv = (byte[])secrets.GetType().GetField("Private")!.GetValue(secrets)!;
    half.End();
    Ok(priv.Length == 32 && priv.All(v => v == 0) && Refusal(() => half.Step([])) == gone, "ended during the handshake");

    // the same planets for the whole act; only frames from the peer count against the idle limit
    (b, a) = Both(idleMs: 300);
    var planets = b.Planets;
    var good = true;
    for (var i = 0; i < 10; i++) { Thread.Sleep(50); good &= a.HearText(b.Say("" + i)) == "" + i && b.HearText(a.Say("" + i)) == "" + i; }
    Ok(good && a.Planets == planets && b.Planets == planets, "a conversation longer than the idle limit");
    f = b.Say("late");
    for (var i = 0; i < 8; i++) { Thread.Sleep(50); Refusal(() => a.Say("anybody there?")); Refusal(() => a.Hear(new byte[60])); }
    Ok(!a.Alive && Refusal(() => a.Hear(f)) == gone, "idle limit");
    (b, a) = Both(idleMs: 100);
    Thread.Sleep(200);
    Ok(Refusal(() => a.Say("x")) == gone && Refusal(() => b.Finish()) == gone && Field(a, "_ch") == null, "idle limit without asking Alive");
    (b, a) = Both(idleMs: null, activeMs: 300);
    Ok(a.Alive && b.Alive, "before the active time has passed");
    Thread.Sleep(400);
    Ok(!a.Alive && Refusal(() => b.Say("x")) == gone, "active time");
    (b, a) = Both(idleMs: null);
    foreach (var m in new[] { a, b }) SetField(m, "_heard", (double)Field(m, "_heard")! - 3000_000);
    Ok(a.Alive && b.Alive && a.HearText(b.Say("x")) == "x", "no idle limit");
    (b, a) = Both();
    foreach (var (m, ago, alive) in new[] { (a, 59_000, true), (b, 60_001, false) })
    { SetField(m, "_heard", (double)Field(m, "_heard")! - ago); Ok(m.Alive == alive, $"default idle limit after {ago} ms"); }
    (b, a) = Both(deltaMs: 100);
    f = b.Say("x");
    Thread.Sleep(200);
    Ok(Refusal(() => a.Hear(f)) == "stale" && a.Alive, "late frame does not end it");

    // a recorded meeting is useless
    var log = new List<byte[]>();
    Meet(Meeting.Request(key, "b", "a", "open"), Meeting.Accept(key, "a", "b", ["open"]), log);
    Ok(log.Count == 7, "seven messages");
    a = Meeting.Accept(key, "a", "b", ["open"]);
    a.Step(log[0]);                                                          // anybody can repeat the first message
    Ok(Refusal(() => a.Step(log[2])) is { } why && why != gone && !a.Ready && !a.Alive && Refusal(() => a.Step(log[2])) == gone, "recorded meeting");

    // wrong partner or act
    foreach (var (k, me, act, reason) in new[] { (other, "b", "open", "request not authentic"), (key, "c", "open", "wrong suite or identity"), (key, "b", "admin", "act not allowed"), (key, "b", "Open", "act not allowed") })
    {
        a = Meeting.Accept(key, "a", "b", ["open"]);
        Ok(Refusal(() => Meet(Meeting.Request(k, me, "a", act), a)) == reason && !a.Alive && !a.Ready && a.Act == null && Field(a, "_link") == null, "refused: " + reason);
    }
    // message 7 made by hand on a plain link
    (Channel B, Meeting A) Upto6()
    {
        var l = Link.Connect(key, "b", "a");
        var x = Meeting.Accept(key, "a", "b", ["open", new string('a', 64)]);
        for (var m = x.Step(l.Hello()); m != null;) m = l.Step(m) is { } r ? x.Step(r) : null;
        return (l.Channel!, x);
    }
    byte[] open = [4, .. "open"u8];
    foreach (var (type, body) in new (byte, byte[])[] { (0, open), (2, open), (3, open), (1, []), (1, [0]), (1, [5, .. "open"u8]), (1, [65, .. new byte[65]]), (1, [255]), (1, [2, 0xff, 0xfe]) })
    {
        var (c, x) = Upto6();
        Ok(x.Alive && !x.Ready && Refusal(() => x.Step(c.Seal(body, type))) == "malformed" && !x.Alive && !x.Ready && Refusal(() => x.Step(c.Seal(open, 1))) == gone, $"malformed act, type {type}, {body.Length} bytes");
    }
    foreach (var act in new[] { "open", new string('a', 64) })
    {
        var (c, x) = Upto6();
        Ok(Refusal(() => x.Say("x")) == early && Refusal(() => x.Hear(c.Seal("x"))) == early, "before the act is known");
        var m7 = c.Seal([(byte)act.Length, .. Encoding.UTF8.GetBytes(act), 1, 2], 1);
        var bad = (byte[])m7.Clone();
        bad[^1] ^= 1;
        Ok(Refusal(() => x.Step(bad)) == "forged" && x.Alive && x.Step(m7) == null && x.Ready && x.Act == act && x.Data.SequenceEqual(new byte[] { 1, 2 }), "forged act, then the real one");
        Ok(Refusal(() => x.Step(m7)) == "the planets have met: use Say() and Hear()" && x.Alive, "step after the meeting");
        Ok(Refusal(() => x.Hear(c.Seal("x", 1))) == "malformed" && Refusal(() => x.Hear(c.Seal("x", 3))) == "malformed" && x.HearText(c.Seal("x")) == "x", "other frame types");
        Ok(x.HearText(c.Seal("end", 2)) == "end" && !x.Alive, "final frame made by hand");
    }

    // garbage does not end it
    (b, a) = Both();
    Ok(Enumerable.Range(0, 200).All(_ => Refusal(() => a.Hear(RandomNumberGenerator.GetBytes(60))) != null) && a.HearText(b.Say("still here")) == "still here", "garbage");
    Parallel.For(0, 200, i => { if (i % 2 == 0) a.Hear(b.Say("p")); else b.Hear(a.Say("p")); });
    Ok(a.Alive && b.Alive && b.Hear(a.Finish()).Length == 0, "several threads");

    // misuse
    foreach (var act in new[] { "", string.Concat(Enumerable.Repeat("가", 22)), "\ud800" })
        try { Meeting.Request(key, "b", "a", act); Ok(false, "bad act accepted"); } catch (ArgumentException) { Ok(true, ""); }
    Ok(Refusal(() => Meeting.Request(key, "b", "a", "x").Say("early")) == early && Refusal(() => Meeting.Accept(key, "a", "b", ["x"]).Start()) != null, "calls out of order");
    return Task.CompletedTask;
}
static void SetField(object o, string name, object value) => o.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(o, value);

async Task ReadmeSame()
{
    static IEnumerable<string> Lines(string s) => s.Split('\n').Select(x => x.Trim()).Where(x => x != "" && x != "using PlanetOsf;");
    var blocks = DataFile("README.md").Split("```csharp\n").Skip(1).Select(x => x.Split("```")[0]);
    Ok(Lines(string.Concat(blocks)).SequenceEqual(Lines(DataFile("Readme.cs").Split("// README\n")[1].Split("// end\n")[0])), "README.md and Readme.cs differ");
    var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!, ["[\"readme\"]"]) { RedirectStandardOutput = true, StandardOutputEncoding = Encoding.UTF8 })!;
    var output = await p.StandardOutput.ReadToEndAsync();
    Ok(output.Trim().ReplaceLineEndings("|") == Readme.Output, "README.md printed " + output);
}

static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
static byte[] UnHex(string s) => Convert.FromHexString(s);

// --- the protocols of interop/ ---

static int Peer(string[] a)
{
    void Out(byte[] b) { Console.Out.Write(Hex(b) + "\n"); Console.Out.Flush(); }
    byte[] In() => UnHex(Console.ReadLine()!.Trim());
    var l = a[0] == "connect" ? Link.Connect(a[1], a[2], a[3]) : Link.Accept(a[1], a[2], a[3]);
    if (a[0] == "connect") Out(l.Hello());
    while (l.Channel == null) if (l.Step(In()) is { } m) Out(m);
    for (var i = 0; i < 5; i++) { Out(l.Channel.Seal($"{a[2]}:{i}")); if (l.Channel.OpenText(In()) != $"{a[3]}:{i}") return 1; }
    Console.Error.Write("ok " + l.Channel.Session + "\n");
    return 0;
}

/// `login key user site`: the server's side of a login by meeting; the last frame carries the session.
static async Task<int> LoginPeer(string[] a)
{
    var srv = new LoginServer(Osf.NewKey(), site: a[3]);
    await srv.EnrollAsync(a[2], a[1]);
    var m = await srv.MeetAsync(a[2]);
    void Out(byte[] b) { Console.Out.Write(Hex(b) + "\n"); Console.Out.Flush(); }
    while (!m.Ready) if (m.Step(UnHex(Console.ReadLine()!.Trim())) is { } r) Out(r);
    var session = await srv.SessionAsync(m);
    if (await srv.WhoamiAsync(session) != a[2]) return 1;
    Out(m.Finish(session!));
    return 0;
}

/// `request|admit key me peer`: one meeting; the accepting side sends the final frame.
void Files(string key, string other)
{
    var dir = Directory.CreateTempSubdirectory("osf-test").FullName;
    string a = Path.Combine(dir, "a"), b = Path.Combine(dir, "b"), c = Path.Combine(dir, "c");
    foreach (var n in new[] { 0, 1, 65535, 65536, 65537, 196608, 200_001 })
    {
        var data = RandomNumberGenerator.GetBytes(n);
        File.WriteAllBytes(a, data);
        Osf.EncryptFile(key, a, b);
        Osf.DecryptFile(key, b, c);
        Ok(File.ReadAllBytes(c).AsSpan().SequenceEqual(data), $"file {n}");
        if (!OperatingSystem.IsWindows()) Ok(File.GetUnixFileMode(c) == (UnixFileMode.UserRead | UnixFileMode.UserWrite), "only the owner can read the target");
        File.Delete(c);
        var box = File.ReadAllBytes(b);
        byte[] flip = [.. box];
        flip[^1] ^= 1;
        var i = 0;
        foreach (var bad in new byte[][] { flip, box[..^1], [.. box, 0], box[..32], box[..31], [], [.. box[..32], .. box] })
        {
            File.WriteAllBytes(b, bad);
            Ok(Refusal(() => Osf.DecryptFile(key, b, c)) != null && !File.Exists(c), $"damaged file {n} {i++}");
        }
        Ok(Refusal(() => Osf.DecryptStream(other, new MemoryStream(box), Stream.Null)) != null, "file with another key");
        MemoryStream sealed_ = new(), plain = new(); Osf.EncryptStream(key, new MemoryStream(data), sealed_); sealed_.Position = 0; Osf.DecryptStream(key, sealed_, plain);
        Ok(plain.ToArray().AsSpan().SequenceEqual(data), $"stream {n}");
        if (n > 65536) Ok(Refusal(() => Osf.DecryptStream(key, new MemoryStream(box[..(32 + 65552)]), Stream.Null)) != null, "file cut between chunks");
    }
    Osf.EncryptFile(key, a, a);
    Osf.DecryptFile(key, a, a);
    Ok(new FileInfo(a).Length == 200_001, "in place");
    Ok(Directory.GetFiles(dir).Length == 2, "no temporary file is left");
    Directory.Delete(dir, true);
}

static int MeetingPeer(string[] a)
{
    void Out(byte[] b) { Console.Out.Write(Hex(b) + "\n"); Console.Out.Flush(); }
    byte[] In() => UnHex(Console.ReadLine()!.Trim());
    var asks = a[0] == "request";
    var m = asks ? Meeting.Request(a[1], a[2], a[3], "열기", "문 3") : Meeting.Accept(a[1], a[2], a[3], ["열기"]);
    if (asks) Out(m.Start());
    while (!m.Ready) if (m.Step(In()) is { } r) Out(r);
    if (m.Act != "열기" || Encoding.UTF8.GetString(m.Data) != "문 3") return 1;
    if (asks)
    {
        Out(m.Say("두 명"));
        if (m.HearText(In()) != "확인" || !m.Alive || m.HearText(In()) != "완료") return 1;
    }
    else
    {
        if (m.HearText(In()) != "두 명") return 1;
        Out(m.Say("확인"));
        Out(m.Finish("완료"));
    }
    Console.Error.Write($"ok {m.Planets!.Value.Accepting} {m.Planets.Value.Requesting} {(m.Alive ? "alive" : "gone")}\n");
    return 0;
}

static int StorePeer(string[] a)
{
    void Out(byte[] b) { Console.Out.Write(Hex(b) + "\n"); Console.Out.Flush(); }
    byte[] In() => UnHex(Console.ReadLine()!.Trim());
    var (own, saved, data) = (a[0] == "own", a[2] + ".planet", new MemoryStream());
    if (a[0] == "pack")
    {
        data.Write(RandomNumberGenerator.GetBytes(2_500_000));
        data.Position = 0;
        var p = new StoragePlanet(data.Length, 60_000, "ET");
        using (var f = File.Create(a[2])) p.Pack(data, f);
        File.WriteAllText(saved, p.Save(a[1]));
    }
    else
    {
        using var f = own ? null : File.OpenRead(a[2]);
        var p = own ? StoragePlanet.Load(a[1], File.ReadAllText(saved)) : null;
        var v = own ? null : new Visitor(f!);
        var m = own ? p!.Meeting(a[1], "이순신") : v!.Meeting(a[1], "ET", "이순신");
        if (!own) Out(m.Start());
        while (!m.Ready) if (m.Step(In()) is { } r) Out(r);
        for (var i = 0; i < 3; i++)
            if (own) Out(p!.Answer(m, In()));
            else { Out(v!.Ask(m, i)); data.Write(v.Read(m, i, In())); }
    }
    Console.Error.Write(own ? "ok\n" : $"ok {Hex(SHA256.HashData(data.ToArray()))}\n");
    return 0;
}

static string Call(string json)
{
    var a = JsonSerializer.Deserialize<JsonElement[]>(json)!;
    string S(int i) => a[i].GetString()!;
    if (S(0) == "readme") { Readme.Run().GetAwaiter().GetResult(); return ""; }
    if (S(0) == "serve") { Serve().GetAwaiter().GetResult(); return ""; }
    object r = S(0) switch
    {
        "encrypt" => Osf.Encrypt(S(1), S(2), a.Length > 3 ? S(3) : ""),
        "decrypt" => Osf.DecryptText(S(1), S(2), a.Length > 3 ? S(3) : ""),
        "sign" => Osf.Sign(S(1), S(2)),
        "verify" => Osf.Verify(S(1), S(2), S(3)),
        "lock" => Osf.LockKey(S(1), S(2)),
        "unlock" => Osf.UnlockKey(S(1), S(2)),
        "canonical" => Osf.CanonicalTx(a[1]),
        "answer" => Answer(S(1), S(2), S(3), a[4].Deserialize<LoginChallenge>()!),
        _ => throw new ArgumentException("unknown function"),
    };
    return JsonSerializer.Serialize(r, new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
}
static LoginAnswer Answer(string user, string key, string nonce, LoginChallenge h)
{
    var c = new LoginClient(user, key, "https://example.com");                                             // fixed client nonce (test only)
    typeof(LoginClient).GetField("_cn", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(c, nonce);
    return c.Answer(h);
}

/// A login server on stdin/stdout: one JSON array per line in, one JSON value per line out.
static async Task Serve()
{
    var srv = new LoginServer(Osf.NewKey(), site: "https://example.com");
    while (Console.ReadLine() is { } line)
    {
        var a = JsonSerializer.Deserialize<JsonElement[]>(line)!;
        object? r = a[0].GetString() switch
        {
            "enroll" => await srv.EnrollAsync(a[1].GetString()!, a[2].GetString()),
            "challenge" => await srv.ChallengeAsync(a[1].Deserialize<LoginHello>()),
            "login" => await srv.LoginAsync(a[1].Deserialize<LoginAnswer>()),
            "whoami" => await srv.WhoamiAsync(a[1].GetString()),
            _ => throw new ArgumentException("unknown request"),
        };
        Console.Out.Write(JsonSerializer.Serialize(r) + "\n");
        Console.Out.Flush();
    }
}

static string Fuzz(string path)
{
    var d = JsonDocument.Parse(File.ReadAllText(path)).RootElement;
    var key = d.GetProperty("key").GetString()!;
    return string.Concat(d.GetProperty("cases").EnumerateArray().Select(c =>
    {
        string f = c[0].GetString()!, s = c[1].GetString()!;
        try
        {
            if (f == "verify") return Osf.Verify(key, "x", s) ? '1' : '0';
            if (f == "decrypt") Osf.Decrypt(key, s); else if (f == "key") Key.Parse(s); else PlanetToken.Parse(s);
            return '1';
        }
        catch (OsfError) { return '0'; }
    }));
}

/// <summary>A web server without a network: path and JSON in, JSON out, null means 401.</summary>
internal sealed class Own : List<int> { public int Amount { get; set; } = 5; }
internal sealed class Wire(Func<string, string, Task<string?>> serve) : HttpMessageHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage q, CancellationToken cancel)
    {
        var path = q.RequestUri!.AbsolutePath;
        var r = path == "/refuse" ? null : await serve(path, await q.Content!.ReadAsStringAsync(cancel));
        return r == null ? new HttpResponseMessage(HttpStatusCode.Unauthorized) : new HttpResponseMessage { Content = new StringContent(r, Encoding.UTF8, "application/json") };
    }
}

/// <summary>Runs a function before a session is stored.</summary>
sealed class HookStore : IStore
{
    private readonly MemoryStore _s = new();
    public Func<Task>? Before; public string? Id;
    public async Task PutAsync(string kind, string id, string value, long? ttlMs = null, string group = "")
    {
        if (kind == "sess" && Before != null) { await Before(); Id = id; }
        await _s.PutAsync(kind, id, value, ttlMs, group);
    }
    public Task<bool> AddAsync(string kind, string id, string value, long? ttlMs = null, string group = "") => _s.AddAsync(kind, id, value, ttlMs, group);
    public Task<string?> GetAsync(string kind, string id) => _s.GetAsync(kind, id);
    public Task<string?> TakeAsync(string kind, string id) => _s.TakeAsync(kind, id);
    public Task<bool> DeleteAsync(string kind, string id) => _s.DeleteAsync(kind, id);
    public Task<int> DeleteGroupAsync(string kind, string group) => _s.DeleteGroupAsync(kind, group);
    public Task PurgeAsync() => _s.PurgeAsync();
}
