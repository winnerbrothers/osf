// Working login site, from the root of the repository: dotnet run --project examples/dotnet/WebLogin  ->  http://localhost:8426
using System.Collections.Concurrent;
using PlanetOsf;

var port = Environment.GetEnvironmentVariable("PORT") ?? "8426";
var site = Environment.GetEnvironmentVariable("OSF_SITE") ?? $"http://localhost:{port}";
var life = TimeSpan.FromSeconds(30);
const int Most = 10_000;

// OSF_SITE is the address users type, e.g. https://example.com. It stops a site that relays logins to this server.
// The master key encrypts all user keys. In production set OSF_MASTER_KEY and give LoginServer an IStore over your database.
var server = new LoginServer(Environment.GetEnvironmentVariable("OSF_MASTER_KEY") ?? Osf.NewKey(),
    site: site);
// A real site also needs a limit on the number of requests per address, and its own check of who may sign up.
var meetings = new ConcurrentDictionary<string, (Meeting Meeting, DateTime End)>();      // one server process keeps them

var builder = WebApplication.CreateBuilder();
builder.WebHost.UseUrls($"http://127.0.0.1:{port}").ConfigureKestrel(o => o.Limits.MaxRequestBodySize = 10_000);
builder.Logging.SetMinimumLevel(LogLevel.Warning);
var app = builder.Build();

string root = app.Environment.ContentRootPath;
while (!File.Exists(Path.Combine(root, "js", "osf.js"))) root = Path.GetDirectoryName(root) ?? throw new FileNotFoundException("run this inside the repository");
app.MapGet("/", () => Results.File(Path.Combine(root, "examples", "web", "login.html"), "text/html; charset=utf-8"));
app.MapGet("/osf.js", () => Results.File(Path.Combine(root, "js", "osf.js"), "text/javascript; charset=utf-8"));

static IResult Error(int code, string text) => Results.Json(new { error = text }, statusCode: code);
void Cookie(HttpContext web, string session) =>
    web.Response.Cookies.Append("sid", session, new() { HttpOnly = true, SameSite = SameSiteMode.Strict, Path = "/", Secure = site.StartsWith("https:") });

// A request body that is not JSON is refused before these functions run, which keeps other sites' forms out.
app.MapPost("/enroll", async (Message d) =>
{
    try { return Results.Json(new { key = await server.EnrollAsync(d.User ?? "") }); }
    catch (AlreadyEnrolled) { return Error(409, "이미 있는 아이디입니다"); }
    catch (ArgumentException) { return Error(400, "bad request"); }
});

// One message of a login; a login takes four calls.
app.MapPost("/meet", async (Message d, HttpContext web) =>
{
    foreach (var (k, v) in meetings) if (DateTime.UtcNow > v.End) meetings.TryRemove(k, out _);
    if (d.Id == null && meetings.Count >= Most) return Error(503, "잠시 후 다시 시도하세요");
    try
    {
        Meeting? m = d.Id == null ? await server.MeetAsync(d.User) : meetings.TryRemove(d.Id, out var o) ? o.Meeting : null;    // taken out: one call at a time
        if (m == null) return Error(401, "로그인이 거부되었습니다");
        if (m.Step(Convert.FromHexString(d.M ?? "")) is { } reply)                       // throws Rejected without the user's key
        {
            var number = Guid.NewGuid().ToString("N");
            meetings[number] = (m, DateTime.UtcNow + life);
            return Results.Json(new { id = number, m = Convert.ToHexString(reply).ToLowerInvariant() });
        }
        if (await server.SessionAsync(m) is not { } session) return Error(401, "로그인이 거부되었습니다");
        await server.LogoutAsync(web.Request.Cookies["sid"]);                            // the session this browser had
        Cookie(web, session);
        return Results.Json(new { m = Convert.ToHexString(m.Finish()).ToLowerInvariant() });       // both planets are gone
    }
    catch (Rejected) { return Error(401, "로그인이 거부되었습니다"); }
    catch (FormatException) { return Error(400, "bad request"); }
});
app.MapPost("/me", async (Message d, HttpContext web) => Results.Json(new { user = await server.WhoamiAsync(web.Request.Cookies["sid"]) }));
app.MapPost("/logout", async (Message d, HttpContext web) =>
{
    await server.LogoutAsync(web.Request.Cookies["sid"]);
    Cookie(web, "");
    return Results.Json(new { });
});

Console.WriteLine($"http://localhost:{port}  (Ctrl+C to stop)");
app.Run();

record Message(string? User, string? Id, string? M);
