// Working login site without a framework, from the root of the repository:
//   javac -d build/java $(find java/src/main -name '*.java')
//   java -cp build/java examples/java/WebLogin.java   ->  http://localhost:8424
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.winnerbrothers.osf.LoginServer;
import org.winnerbrothers.osf.Meeting;
import org.winnerbrothers.osf.Osf;
import org.winnerbrothers.osf.OsfException;

public class WebLogin {
    static final int PORT = Integer.parseInt(env("PORT", "8424"));
    static final long LIFE = 30_000;
    static final int MOST = 10_000;
    static final String SITE = env("OSF_SITE", "http://localhost:" + PORT), SECURE = SITE.startsWith("https:") ? "; Secure" : "";
    static final Map<String, String[]> FILES = Map.of("/", new String[] {"text/html", "examples/web/login.html"}, "/osf.js", new String[] {"text/javascript", "js/osf.js"});

    // OSF_SITE is the address users type, e.g. https://example.com. It stops a site that relays logins to this server.
    // The master key encrypts all user keys. In production set OSF_MASTER_KEY and give LoginServer a Store over your database.
    static final LoginServer SERVER = new LoginServer(env("OSF_MASTER_KEY", Osf.newKey())).withSite(SITE);
    // A real site also needs a limit on the number of requests per address, and its own check of who may sign up.

    record Open(Meeting meeting, long end) {}
    record Reply(int code, String json, String cookie) { Reply(int code, String json) { this(code, json, null); } }
    static final Map<String, Open> MEETINGS = new ConcurrentHashMap<>();   // one server process keeps them

    /** One message of a login; a login takes four calls. {@code old}: the session this browser had. */
    static Reply meet(String user, String id, String message, String old) {
        long now = System.currentTimeMillis();
        MEETINGS.values().removeIf(o -> now > o.end());
        if (id == null && MEETINGS.size() >= MOST) return new Reply(503, error("잠시 후 다시 시도하세요"));
        Open open = id == null ? new Open(SERVER.meet(user), 0) : MEETINGS.remove(id);      // taken out: one call at a time
        if (open == null) return new Reply(401, error("로그인이 거부되었습니다"));
        Meeting m = open.meeting();
        byte[] out = m.step(HexFormat.of().parseHex(message == null ? "" : message));       // throws Rejected without the user's key
        if (out != null) {
            String number = UUID.randomUUID().toString();
            MEETINGS.put(number, new Open(m, now + LIFE));
            return new Reply(200, Osf.canonicalTx(Map.of("id", number, "m", HexFormat.of().formatHex(out))));
        }
        String token = SERVER.session(m);
        if (token == null) return new Reply(401, error("로그인이 거부되었습니다"));
        SERVER.logout(old);
        return new Reply(200, Osf.canonicalTx(Map.of("m", HexFormat.of().formatHex(m.finish()))), token);     // both planets are gone
    }

    static Reply post(HttpExchange x) throws IOException {
        String type = x.getRequestHeaders().getFirst("content-type"), cookies = x.getRequestHeaders().getFirst("cookie");
        if (type == null || !type.startsWith("application/json")) return new Reply(415, error("json only"));   // keeps other sites' forms out
        Matcher c = Pattern.compile("(?:^|; )sid=([0-9a-f]+)").matcher(cookies == null ? "" : cookies);
        String sid = c.find() ? c.group(1) : null;
        byte[] raw = x.getRequestBody().readNBytes(10_001);
        if (raw.length > 10_000) return new Reply(400, error("bad request"));
        String body = new String(raw, StandardCharsets.UTF_8);
        try {
            switch (x.getRequestURI().getPath()) {
                case "/enroll": return new Reply(200, Osf.canonicalTx(Map.of("key", SERVER.enroll(field(body, "user")))));
                case "/meet": return meet(field(body, "user"), field(body, "id"), field(body, "m"), sid);
                case "/me":
                    String user = SERVER.whoami(sid);
                    return new Reply(200, user == null ? "{\"user\":null}" : Osf.canonicalTx(Map.of("user", user)));
                case "/logout": SERVER.logout(sid); return new Reply(200, "{}", "");
                default: return new Reply(404, error("not found"));
            }
        } catch (OsfException.Rejected e) {
            return new Reply(401, error("로그인이 거부되었습니다"));
        } catch (OsfException.AlreadyEnrolled e) {
            return new Reply(409, error("이미 있는 아이디입니다"));
        } catch (OsfException | IllegalArgumentException e) {
            return new Reply(400, error("bad request"));
        }
    }

    public static void main(String[] args) throws IOException {
        System.setProperty("sun.net.httpserver.maxReqTime", "10");          // seconds for a request; otherwise slow clients hold all threads
        HttpServer web = HttpServer.create(new InetSocketAddress("127.0.0.1", PORT), 0);
        web.setExecutor(Executors.newFixedThreadPool(8));
        web.createContext("/", x -> {
            try {
                if (x.getRequestMethod().equals("GET")) {
                    String[] f = FILES.get(x.getRequestURI().getPath());
                    if (f == null) send(x, 404, "text/plain", new byte[0]); else send(x, 200, f[0], Files.readAllBytes(Path.of(f[1])));
                    return;
                }
                Reply r = post(x);
                if (r.cookie() != null) x.getResponseHeaders().set("set-cookie", "sid=" + r.cookie() + "; HttpOnly; SameSite=Strict; Path=/" + SECURE);
                send(x, r.code(), "application/json", r.json().getBytes(StandardCharsets.UTF_8));
            } catch (RuntimeException e) {
                e.printStackTrace();
                send(x, 500, "text/plain", new byte[0]);
            } finally {
                x.close();
            }
        });
        web.start();
        System.out.println("http://localhost:" + PORT + "  (Ctrl+C to stop)");
    }

    static void send(HttpExchange x, int code, String type, byte[] body) throws IOException {
        x.getResponseHeaders().set("content-type", type + "; charset=utf-8");
        x.sendResponseHeaders(code, body.length == 0 ? -1 : body.length);
        if (body.length > 0) x.getResponseBody().write(body);
    }
    static String env(String name, String other) { return System.getenv().getOrDefault(name, other); }
    static String error(String text) { return Osf.canonicalTx(Map.of("error", text)); }

    /** A text field of the flat JSON objects that login.html sends. With a framework use its JSON reader instead. */
    static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\"\\s*:\\s*\"([^\"\\\\]*+(?:\\\\.[^\"\\\\]*+)*+)\"").matcher(json);
        if (!m.find()) return null;
        return Pattern.compile("\\\\(?:u([0-9a-fA-F]{4})|(.))").matcher(m.group(1)).replaceAll(e -> Matcher.quoteReplacement(
            e.group(1) != null ? "" + (char) Integer.parseInt(e.group(1), 16) : switch (e.group(2)) { case "n" -> "\n"; case "t" -> "\t"; case "r" -> "\r"; case "b" -> "\b"; case "f" -> "\f"; default -> e.group(2); }));
    }
}
