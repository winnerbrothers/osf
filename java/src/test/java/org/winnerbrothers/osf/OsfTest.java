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

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;

/** Known answers from kat/vectors.json plus behaviour tests. Run from any directory with the path of vectors.json. */
public class OsfTest {
    private static final AtomicInteger CHECKS = new AtomicInteger(), FAILED = new AtomicInteger();

    interface Act { void run() throws Exception; }

    static void ok(boolean good, String what) {
        CHECKS.incrementAndGet();
        if (!good) {
            FAILED.incrementAndGet();
            System.out.println("FAIL " + what);
        }
    }

    /** Checks the exact type, and the message if one is given. */
    static void refused(Class<? extends Exception> type, String message, Act f, String what) {
        try {
            f.run();
            ok(false, what + ": accepted");
        } catch (Exception e) {
            ok(e.getClass() == type && (message == null || message.equals(e.getMessage())), what + ": " + e);
        }
    }

    static void rejected(String reason, Act f, String what) { refused(OsfException.Rejected.class, reason, f, what); }

    static String repeat(String s, int n) { return String.join("", Collections.nCopies(n, s)); }

    // -- known answers ---------------------------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> list(Object kat, String name) { return (List<Map<String, Object>>) ((Map<String, Object>) kat).get(name); }
    static String s(Map<String, Object> v, String name) { return (String) v.get(name); }
    static long n(Map<String, Object> v, String name) { return (Long) v.get(name); }

    static void knownAnswers(Path file) throws IOException {
        Object kat = Json.parse(Files.readString(file));
        int vectors = 0;
        for (Map<String, Object> v : list(kat, "tags")) {
            Key k = Key.parse(s(v, "key"));
            Key.Planet p = k.planet("");
            long t = n(v, "t");
            List<String> got = new ArrayList<>();
            for (long x : new long[] {p.lon(), p.lat(), p.az(), p.wh(), p.wv()}) got.add(Crypto.hex(x));
            ok(k.fingerprint().equals(v.get("fingerprint")) && got.equals(v.get("planet")), "planet " + vectors);
            ok(k.state(t).equals(v.get("state")) && Crypto.hex(k.stateKey(t)).equals(v.get("stateKey")), "state " + vectors);
            ok(Osf.tag(s(v, "key"), t, s(v, "nonce"), s(v, "domain"), s(v, "aad")).equals(v.get("tag")), "tag " + vectors);
            ok(Osf.verifyTag(s(v, "key"), t, s(v, "nonce"), s(v, "tag"), s(v, "domain"), s(v, "aad")), "verifyTag " + vectors++);
        }
        for (Map<String, Object> v : list(kat, "boxes")) {
            byte[] plain = Osf.decrypt(s(v, "key"), s(v, "box"), s(v, "aad"));
            ok(Crypto.hex(Crypto.sha256(plain)).equals(v.get("plainSha256")), "box " + vectors);
            ok(v.get("plainHex") == null || Crypto.hex(plain).equals(v.get("plainHex")), "box text " + vectors++);
        }
        for (Map<String, Object> v : list(kat, "signed")) ok(Osf.verify(s(v, "key"), s(v, "data"), s(v, "token"), s(v, "purpose")), "signed " + vectors++);
        for (Map<String, Object> v : list(kat, "tokens")) {
            PlanetToken t = PlanetToken.parse(s(v, "token"));
            ok(t.info().equals(v.get("token")) && t.predict(n(v, "t")).equals(v.get("predict")), "token " + vectors++);
        }
        for (Map<String, Object> v : list(kat, "frames")) {
            byte[] f = Channel.frame(Crypto.unhex(s(v, "dirKey")), PlanetToken.parse(s(v, "token")), (int) n(v, "type"), n(v, "seq"), n(v, "t"),
                Crypto.unhex(s(v, "dataHex")));
            ok(Crypto.hex(f).equals(v.get("frame")), "frame " + vectors++);
        }
        for (Map<String, Object> v : list(kat, "tx")) ok(Osf.canonicalTx(v.get("tx")).equals(v.get("canonical")), "tx " + vectors++);
        System.out.println(vectors + " known-answer vectors");
        ok(vectors >= 262, "all vectors were read");
    }

    // -- data ------------------------------------------------------------------------------------------------------

    static void data() {
        String k = Osf.newKey(), other = Osf.newKey(), c = Osf.encrypt(k, "비밀 🌍", "a");
        ok(k.length() == 59 && Osf.decryptText(k, c, "a").equals("비밀 🌍"), "encrypt");
        ok(Osf.decryptText(k, Osf.encrypt(k, "")).isEmpty() && !Osf.encrypt(k, "x").equals(Osf.encrypt(k, "x")), "empty and fresh");
        byte[] big = Crypto.random(1_000_000);
        ok(Arrays.equals(Osf.decrypt(k, Osf.encrypt(k, big)), big), "bytes");
        rejected("wrong key or altered data", () -> Osf.decrypt(other, c, "a"), "wrong key");
        rejected("wrong key or altered data", () -> Osf.decrypt(k, c), "wrong aad");
        for (int i = 0; i < c.length(); i++) for (char r : "0A.".toCharArray()) if (c.charAt(i) != r) {
            String bad = c.substring(0, i) + r + c.substring(i + 1);
            rejected(null, () -> Osf.decrypt(k, bad, "a"), "altered " + i);
        }
        for (int i = 0; i < c.length(); i++) {
            String cut = c.substring(0, i);
            rejected(null, () -> Osf.decrypt(k, cut, "a"), "cut " + i);
        }
        for (String bad : new String[] {null, "", "....", c + "=", c + "\n", " " + c, c.replaceFirst("osfe", "osfs"), c.replaceFirst("\\.", ".0"), "osfe.9007199254740992.AAAAAAAAAAAAAAAAAAAAAA.AAAA"}) {
            rejected("malformed", () -> Osf.decrypt(k, bad, "a"), "malformed " + bad);
        }
        for (String bad : new String[] {null, "", "osfk_", k.substring(1), k.substring(0, 58), k + "A", k + "=", k + "\n", k.toUpperCase(), "osfk__" + k.substring(6)}) {
            refused(OsfException.InvalidKey.class, "not an osfk_ key", () -> Osf.encrypt(bad, "x"), "bad key");
        }

        String t = Osf.sign(k, "pay 100", "tx");
        ok(Osf.verify(k, "pay 100", t, "tx") && Osf.verify(k, "pay 100", t, "tx", 60_000), "sign");
        ok(!Osf.verify(k, "pay 101", t, "tx") && !Osf.verify(k, "pay 100", t) && !Osf.verify(other, "pay 100", t, "tx"), "sign: data, purpose, key");
        for (int i = 0; i < t.length(); i++) ok(!Osf.verify(k, "pay 100", t.substring(0, i) + (t.charAt(i) == '1' ? '2' : '1') + t.substring(i + 1), "tx"), "altered token " + i);
        for (String bad : new String[] {null, "", "...", t + "\n", t + ".", t.toUpperCase()}) ok(!Osf.verify(k, "pay 100", bad, "tx"), "bad token");
        Key p = Key.parse(k);
        byte[] d = {1, 2};
        String old = p.sign(d, "data", 1_000_000);
        ok(p.verify(d, old, "data", 5000L, 1_005_000) && !p.verify(d, old, "data", 5000L, 1_005_001), "age limit");
        ok(p.verify(d, old, "data", 5000L, 999_000) && !p.verify(d, old, "data", 5000L, 998_999), "from the future");
        ok(p.verify(d, old, "data") && !p.verify(d, old, "data", 5000), "no limit");
        for (Act f : List.<Act>of(() -> Osf.tag(k, 1, "n", "Auth", ""), () -> Osf.tag(k, 1, "a|b", "auth", ""), () -> Osf.tag(k, -1, "n", "auth", ""),
            () -> Osf.tag(k, 1L << 53, "n", "auth", ""), () -> Osf.tag(k, 1, "n\n", "auth", ""), () -> Osf.encrypt(k, "\ud800"))) {
            refused(IllegalArgumentException.class, null, f, "bad argument");
        }
        ok(!Osf.verifyTag(k, 1, "a|b", "x", "auth", "") && !Osf.verifyTag(k, 1, "n", null, "auth", ""), "verifyTag refuses");

        // The unused low bits of the last character must be zero: one text per value.
        String last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        String twin = k.substring(0, 58) + last.charAt(last.indexOf(k.charAt(58)) + 1);
        refused(OsfException.InvalidKey.class, null, () -> Key.parse(twin), "second encoding of a key");
        String[] part = c.split("\\.");
        String salt = part[2].substring(0, 21) + last.charAt(last.indexOf(part[2].charAt(21)) + 1);
        rejected("malformed", () -> Osf.decrypt(k, part[0] + "." + part[1] + "." + salt + "." + part[3], "a"), "second encoding of a salt");

        // Nothing printable contains the secret.
        String secret = k.substring(20, 40), hexSeed = Crypto.hex(Crypto.unb64u(k.substring(5))).substring(20, 60);
        for (Object o : new Object[] {p, Link.connect(k, "a", "b"), new LoginClient("이순신", p), new LoginServer(k)}) {
            ok(!o.toString().contains(secret) && !o.toString().contains(hexSeed), "toString " + o);
        }
        for (Act f : List.<Act>of(() -> Key.parse(k + "A"), () -> Osf.unlockKey(k, "pw"), () -> Osf.decrypt(k, k))) {
            try {
                f.run();
                ok(false, "accepted");
            } catch (Exception e) {
                ok(!e.toString().contains(secret) && e.getCause() == null, "exception text");
            }
        }
    }

    static void passwords() {
        String k = Osf.newKey(), l = Osf.lockKey(k, "긴 비밀번호 🌍");
        ok(Osf.unlockKey(l, "긴 비밀번호 🌍").equals(k), "password");
        rejected("wrong password or altered data", () -> Osf.unlockKey(l, "긴 비밀번호"), "wrong password");
        rejected("wrong password or altered data", () -> Osf.unlockKey(l.substring(0, 60) + (l.charAt(60) == 'A' ? 'B' : 'A') + l.substring(61), "긴 비밀번호 🌍"), "altered lock");
        for (String bad : new String[] {null, "", l.replace("600000", "1"), l.replace("600000", "0600000"), l + ".", l + "="}) {
            rejected("malformed", () -> Osf.unlockKey(bad, "x"), "malformed lock");
        }
        ok(Osf.unlockKey(Osf.lockKey(k, ""), "").equals(k), "empty password");
        refused(OsfException.InvalidKey.class, null, () -> Osf.lockKey("x", "pw"), "lock needs a key");
    }

    static void files() throws IOException {
        String k = Osf.newKey();
        Path dir = Files.createTempDirectory("osf-test"), a = dir.resolve("a"), b = dir.resolve("b"), c = dir.resolve("c");
        try {
            for (int len : new int[] {0, 1, 65535, 65536, 65537, 131072, 200000}) {
                byte[] d = Crypto.random(len);
                Files.write(a, d);
                Osf.encryptFile(k, a, b);
                java.io.ByteArrayOutputStream sealed = new java.io.ByteArrayOutputStream(), plain = new java.io.ByteArrayOutputStream();
                Key.parse(k).encryptStream(new java.io.ByteArrayInputStream(Files.readAllBytes(a)), sealed);
                Key.parse(k).decryptStream(new java.io.ByteArrayInputStream(sealed.toByteArray()), plain);
                ok(Arrays.equals(plain.toByteArray(), Files.readAllBytes(a)), "stream");
                Osf.decryptFile(k, b, c);
                ok(Arrays.equals(Files.readAllBytes(c), d), "file " + len);
                Files.delete(c);
                byte[] e = Files.readAllBytes(b);
                List<byte[]> bad = new ArrayList<>(List.of(Arrays.copyOf(e, e.length - 1), Arrays.copyOf(e, e.length + 1), Arrays.copyOf(e, 32), Arrays.copyOf(e, 31)));
                if (len > 65536) {
                    bad.add(Arrays.copyOf(e, 32 + 65552));                  // cut between chunks
                    byte[] swapped = e.clone();                              // chunks exchanged
                    int n = Math.min(65552, e.length - 32 - 65552);
                    System.arraycopy(e, 32, swapped, 32 + 65552, n);
                    System.arraycopy(e, 32 + 65552, swapped, 32, n);
                    bad.add(swapped);
                }
                byte[] flip = e.clone();
                flip[20] ^= 1;
                bad.add(flip);
                for (byte[] x : bad) {
                    Files.write(b, x);
                    rejected(null, () -> Osf.decryptFile(k, b, c), "altered file " + len);
                    ok(!Files.exists(c), "no partial output");
                }
            }
            try (var left = Files.list(dir)) { ok(left.count() == 2, "temporary files removed"); }
        } finally {
            for (Path p : new Path[] {a, b, c, dir}) Files.deleteIfExists(p);
        }
    }

    static void json() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("\uffff", 1);
        m.put("😀", -5L);                                  // above U+FFFF: last by code point, first by UTF-16 unit
        m.put("a", Arrays.asList(true, null, "\u0001\"\\/\b\f\n\r\t\u007f\u2028", new Object[] {}, Map.of()));
        String t = Osf.canonicalTx(m);
        ok(t.equals("{\"a\":[true,null,\"\\u0001\\\"\\\\/\\b\\f\\n\\r\\t\u007f\u2028\",[],{}],\"\uffff\":1,\"😀\":-5}"), "canonical " + t);
        ok(Osf.canonicalTx(Json.parse(t)).equals(t), "read back");
        ok("이A/".equals(Json.parse(" \"\\uC774\\u0041\\/\" ")) && Json.parse("1.5e1").equals(15.0), "escapes and numbers");
        for (Object bad : new Object[] {1.5, 5.0, 1L << 53, Map.of(1, 2), new Object()}) refused(IllegalArgumentException.class, null, () -> Osf.canonicalTx(bad), "not a transaction");
        for (String bad : new String[] {"", "{", "[1,]", "{\"a\":1,}", "01", "+1", "1 2", "\"\n\"", "\"\\x\"", "\"\\u12\"", "\"\\u+123\"", "nul", "{a:1}", "'a'", "\"a", "\"\\", "-", "1.", repeat("[", 100_000)}) {
            refused(IllegalArgumentException.class, "not JSON", () -> Json.parse(bad), "not JSON");
        }
    }

    static Object deep(int n) { Object v = 1; for (int i = 0; i < n; i++) v = List.of(v); return v; }
    static void transactions() throws Exception {
        String k = Osf.newKey();
        TxVerifier bank = new TxVerifier();
        Map<String, Object> tx = Map.of("to", "김좌진", "amount", 5);
        String t = Osf.signTx(k, tx);
        ok(!bank.accept(k, Map.of("to", "김좌진", "amount", 6), t) && !bank.accept(Osf.newKey(), tx, t) && !bank.accept(k, tx, null), "altered transaction");
        ok(once(() -> bank.accept(k, new TreeMap<>(tx), t)) == 1 && !bank.accept(k, tx, t), "transaction once");
        String old = Key.parse(k).sign(Crypto.utf8(Osf.canonicalTx(tx)), "tx", System.currentTimeMillis() - 61_000);
        ok(!bank.accept(k, tx, old), "expired transaction");
        java.util.Properties pay = new java.util.Properties(); pay.put("amount", "500"); java.util.Properties defaults = new java.util.Properties(pay); defaults.put("to", "x");
        Map<Object, Object> twice = new java.util.IdentityHashMap<>(); twice.put(new String("a"), 1); twice.put(new String("a"), 2);
        for (Object bad : new Object[] {Map.of("amount", 1.5), Map.of("x", "\ud800"), new Object(), Map.of(1, 2), deep(100_000), defaults, twice}) {
            ok(!bank.accept(k, bad, t), "not a transaction");
            try { Osf.signTx(k, bad); ok(false, "signed what is not a transaction"); } catch (IllegalArgumentException e) { ok(true, ""); }
        }
        Store st = Store.inMemory();
        st.put("tx", "old", "1", 1, "");
        int[] purged = {0};
        Store counted = (Store) java.lang.reflect.Proxy.newProxyInstance(Store.class.getClassLoader(), new Class<?>[] {Store.class}, (p, m, a) -> {
            if (m.getName().equals("purge")) purged[0]++;
            return m.invoke(st, a);
        });
        TxVerifier v = new TxVerifier(counted, 1000);
        for (int i = 0; i < 3; i++) ok(v.accept(k, Map.of("i", i), Osf.signTx(k, Map.of("i", i))), "accepted");
        ok(purged[0] == 1, "old transactions are removed");
        for (Runnable r : new Runnable[] {() -> Link.connect(k, "a", "b", new Link.Options().maxRttMs(Double.NaN)), () -> Link.accept(k, "a", "b", new Link.Options().maxRttMs(-1)),
            () -> Meeting.request(k, "a", "b", "x", new byte[0], new Meeting.Options().idleMs(Double.NaN)), () -> Meeting.accept(k, "a", "b", List.of("x"), new Meeting.Options().idleMs(-1)), () -> new TxVerifier(st, Long.MAX_VALUE), () -> new LoginServer(k, st, 5000, Long.MAX_VALUE), () -> new LoginServer(k, st, -1, 1),
            () -> Link.connect(k, "a", "b", new Link.Options().activeMs(Long.MAX_VALUE))}) {
            try { r.run(); ok(false, "bad time"); } catch (IllegalArgumentException e) { ok(true, ""); }
        }
        try { Osf.decryptText(k, Osf.encrypt(k, new byte[] {(byte) 0xff})); ok(false, "bytes as text"); } catch (OsfException.Rejected e) { ok(true, ""); }
    }

    /** Waits on the wall clock, which virtual machines sometimes set back. */
    static void sleepUntil(long wallTime) throws InterruptedException {
        while (System.currentTimeMillis() < wallTime) Thread.sleep(20);
    }

    /** Runs the same thing in 16 threads; returns how many succeeded. */
    static int once(Callable<Boolean> f) throws Exception {
        ExecutorService ex = Executors.newFixedThreadPool(16);
        try {
            int n = 0;
            for (Future<Boolean> r : ex.invokeAll(Collections.nCopies(16, f))) if (r.get()) n++;
            return n;
        } finally {
            ex.shutdown();
        }
    }

    // -- login -----------------------------------------------------------------------------------------------------

    static void login() throws Exception {
        String master = Osf.newKey(), user = "이순신";
        LoginServer srv = new LoginServer(master);
        String key = srv.enroll(user);
        LoginClient c = new LoginClient(user, key);
        LoginClient.Hello h = LoginClient.Hello.fromJson(c.start().toJson());
        LoginServer.Challenge ch = LoginServer.Challenge.fromJson(srv.challenge(h).toJson());
        LoginClient.Answer a = LoginClient.Answer.fromJson(c.answer(ch).toJson());
        List<String> tokens = Collections.synchronizedList(new ArrayList<>());
        ok(once(() -> { String t = srv.login(a); if (t != null) tokens.add(t); return t != null; }) == 1 && srv.login(a) == null, "login once");
        String tok = tokens.get(0);
        ok(user.equals(srv.whoami(tok)) && srv.whoami(null) == null && srv.whoami(repeat("0", 64)) == null && srv.whoami(tok + "\n") == null, "whoami");
        refused(OsfException.AlreadyEnrolled.class, user, () -> srv.enroll(user), "takeover");
        LoginServer at = srv.withSite("https://example.com");
        for (String bad : new String[] {null, "", "a|b", "a\nb", repeat("x", 129), "\ud800", "https://example.com"}) refused(IllegalArgumentException.class, null, () -> at.enroll(bad), "a name that could not log in");
        at.enroll(repeat("가", 128));
        refused(OsfException.class, "call start() first", () -> c.answer(ch), "answer twice");

        LoginServer evil = new LoginServer(Osf.newKey());
        evil.enroll(user);
        for (LoginServer s : List.of(evil, new LoginServer(Osf.newKey()))) {
            refused(OsfException.ServerNotAuthentic.class, "server proof is wrong or made for another site", () -> c.answer(s.challenge(c.start())), "fake server");
        }
        refused(OsfException.ServerNotAuthentic.class, "server proof is wrong or made for another site", () -> { c.start(); c.answer(ch); }, "replayed challenge");
        for (LoginServer.Challenge bad : new LoginServer.Challenge[] {null, new LoginServer.Challenge(null, null, 0, null), new LoginServer.Challenge("x", "y", 1, "z")}) {
            refused(OsfException.ServerNotAuthentic.class, "malformed server answer", () -> { c.start(); c.answer(bad); }, "malformed challenge");
        }
        // Wrong answers; each one uses up its challenge.
        List<UnaryOperator<LoginClient.Answer>> changes = List.of(
            x -> new LoginClient.Answer(x.id(), x.time(), x.tag().substring(1) + "g"), x -> new LoginClient.Answer(x.id(), x.time(), null),
            x -> new LoginClient.Answer(x.id(), x.time() + 1, x.tag()), x -> new LoginClient.Answer(x.id(), x.time() - 1, x.tag()),
            x -> new LoginClient.Answer(x.id(), Long.MIN_VALUE, x.tag()), x -> new LoginClient.Answer(x.id(), Long.MAX_VALUE, x.tag()));
        for (UnaryOperator<LoginClient.Answer> f : changes) {
            LoginClient.Answer good = c.answer(srv.challenge(c.start()));
            ok(srv.login(f.apply(good)) == null && srv.login(good) == null, "altered answer");
        }
        // Correctly signed for a time before the challenge or in the future.
        for (long shift : new long[] {-1, 60_000}) {
            LoginClient.Hello m = c.start();
            LoginServer.Challenge x = srv.challenge(m);
            String u = Crypto.shaHex(user);
            long time = x.time() + shift;
            ok(srv.login(new LoginClient.Answer(x.id(), time, Osf.tag(key, time, m.nonce(), "login-c", u + "|" + x.id() + "|" + x.nonce()))) == null, "answer time " + shift);
        }
        LoginClient wrong = new LoginClient(user, Osf.newKey());
        LoginServer.Challenge forWrong = srv.challenge(wrong.start());
        refused(OsfException.ServerNotAuthentic.class, null, () -> wrong.answer(forWrong), "wrong user key");
        ok(srv.login(null) == null && srv.login(new LoginClient.Answer(null, 0, null)) == null && srv.login(new LoginClient.Answer("q", 1, "")) == null, "junk");
        ok(srv.challenge("김좌진", h.nonce()).proof().length() == 64, "unknown user looks the same");
        for (String u : new String[] {null, "", "\ud800", repeat("이", 257)}) rejected("malformed", () -> srv.challenge(u, h.nonce()), "bad user");
        for (String n : new String[] {null, "", h.nonce().toUpperCase() + "0", h.nonce() + "\n"}) rejected("malformed", () -> srv.challenge(user, n), "bad nonce");
        for (String j : new String[] {null, "", "5", "[]", "{}", "{\"id\":1,\"time\":1,\"tag\":\"\"}", "{\"id\":\"q\",\"time\":1.0,\"tag\":\"\"}", "{\"id\":\"q\",\"time\":-1,\"tag\":\"\"}"}) {
            rejected("malformed", () -> LoginClient.Answer.fromJson(j), "bad JSON");
        }
        // Too late, expired session, stored data useless without the master key.
        Store store = Store.inMemory();
        LoginServer quick = new LoginServer(master, store, 500, 500);
        LoginClient kim = new LoginClient("김좌진", quick.enroll("김좌진"));
        LoginClient.Answer late = kim.answer(quick.challenge(kim.start()));
        sleepUntil(System.currentTimeMillis() + 700);
        ok(quick.login(late) == null, "late answer");
        String s = quick.login(kim.answer(quick.challenge(kim.start())));
        ok("김좌진".equals(quick.whoami(s)), "short session");
        sleepUntil(System.currentTimeMillis() + 700);
        ok(quick.whoami(s) == null, "expired session");
        rejected(null, () -> new LoginServer(Osf.newKey(), store).challenge(kim.start()), "wrong master key");

        String second = srv.login(c.answer(srv.challenge(c.start())));
        ok(srv.logout(second) && !srv.logout(second) && srv.whoami(second) == null && srv.whoami(tok) != null, "logout");
        ok(srv.logoutEverywhere(user) == 1 && srv.whoami(tok) == null, "logout everywhere");
        srv.remove(user);
        ok(!srv.isEnrolled(user), "remove");
        replaceKey();
    }

    /** New key in one step; a login with the old key that is under way at that moment must not leave a session. */
    static void replaceKey() throws Exception {
        LoginServer[] srv = new LoginServer[1];
        String[] during = new String[2];                     // {user to give a new key while a session is stored, stored session id}
        Store real = Store.inMemory();
        Store hook = (Store) java.lang.reflect.Proxy.newProxyInstance(OsfTest.class.getClassLoader(), new Class<?>[] {Store.class}, (p, m, a) -> {
            if (m.getName().equals("put") && a[0].equals("sess") && during[0] != null) {
                srv[0].replaceKey(during[0]);
                during[1] = (String) a[1];
            }
            return m.invoke(real, a);
        });
        srv[0] = new LoginServer(Osf.newKey(), hook);
        String k1 = srv[0].enroll("이순신");
        LoginClient c1 = new LoginClient("이순신", k1);
        String t1 = srv[0].login(c1.answer(srv[0].challenge(c1.start())));
        String k2 = srv[0].replaceKey("이순신");
        LoginClient c2 = new LoginClient("이순신", k2);
        String t2 = srv[0].login(c2.answer(srv[0].challenge(c2.start())));
        ok(srv[0].whoami(t1) == null && "이순신".equals(srv[0].whoami(t2)), "replaceKey");
        refused(OsfException.ServerNotAuthentic.class, null, () -> c1.answer(srv[0].challenge(c1.start())), "old key after replaceKey");
        try { srv[0].replaceKey("김좌진"); ok(false, "replaceKey needs a user"); } catch (IllegalArgumentException e) { ok(!srv[0].isEnrolled("김좌진"), "no user made"); }
        during[0] = "이순신";
        ok(srv[0].login(c2.answer(srv[0].challenge(c2.start()))) == null && during[1] != null && real.get("sess", during[1]) == null, "key replaced during a login");
    }

    static void http() throws Exception {
        HttpServer web = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        LoginServer srv = new LoginServer(Osf.newKey()).withSite("http://127.0.0.1:" + web.getAddress().getPort());
        String key = srv.enroll("이순신");
        web.createContext("/challenge", x -> reply(x, 200, srv.challenge(LoginClient.Hello.fromJson(new String(x.getRequestBody().readAllBytes(), "UTF-8"))).toJson()));
        web.createContext("/login", x -> {
            String t = srv.login(LoginClient.Answer.fromJson(new String(x.getRequestBody().readAllBytes(), "UTF-8")));
            reply(x, t == null ? 401 : 200, String.valueOf(t));
        });
        web.start();
        try {
            URI base = URI.create("http://127.0.0.1:" + web.getAddress().getPort());
            ok("이순신".equals(srv.whoami(new LoginClient("이순신", key).login(base.resolve("/challenge"), base.resolve("/login")))), "login over HTTP");
            rejected("login refused (HTTP 404)", () -> new LoginClient("이순신", key).login(base.resolve("/none"), base.resolve("/login")), "HTTP error");
            URI relay = URI.create("http://localhost:" + web.getAddress().getPort());      // forwards everything to the real server
            refused(OsfException.ServerNotAuthentic.class, "server proof is wrong or made for another site", () -> new LoginClient("이순신", key).login(relay.resolve("/challenge"), relay.resolve("/login")), "relayed login");
            ok(LoginClient.origin(URI.create("HTTPS://Example.com:443/a")).equals("https://example.com") && LoginClient.origin(URI.create("https://[::1]:8443/x")).equals("https://[::1]:8443"), "origin");
        } finally {
            web.stop(0);
        }
    }

    static void reply(HttpExchange x, int status, String body) throws IOException {
        byte[] b = Crypto.utf8(body);
        x.sendResponseHeaders(status, b.length);
        x.getResponseBody().write(b);
        x.close();
    }

    // -- link ------------------------------------------------------------------------------------------------------

    static final class Two {
        final Link b, a;
        Two(String k, Link.Options o) {
            b = Link.connect(k, "drone-7", "기지", o);
            a = Link.accept(k, "기지", "drone-7", o);
        }
        /** Delivers messages up to number `n` and returns that message without delivering it (null: run to the end). */
        byte[] upTo(int n) {
            byte[] m = b.hello();
            for (int i = 1; i < n && m != null; i++) m = (i % 2 == 1 ? a : b).step(m);
            return m;
        }
        /** The connecting side's estimate is wrong by at most half its round trip. */
        boolean clocksAgree() {
            long before = b.channel().time(), other = a.channel().time(), after = b.channel().time();
            double error = b.rttMs() / 2 + 3;
            return other >= before - error && other <= after + error;
        }
        Two open() { ok(upTo(9) == null && a.channel() != null && b.channel() != null, "handshake"); return this; }
    }

    static Two two(String k) { return new Two(k, new Link.Options()); }

    static void handshake() throws Exception {
        String k = Osf.newKey();
        for (int i = 0; i < 100; i++) {
            Two t = two(k).open();
            ok(t.a.channel().session().equals(t.b.channel().session()) && t.clocksAgree(), "same session");
        }
        for (int n = 1; n <= 6; n++) for (int variant = 0; variant < 6; variant++) {      // every message altered, cut, replaced
            Two t = two(k);
            byte[] m = t.upTo(n), bad = m.clone();
            Link to = n % 2 == 1 ? t.a : t.b;
            if (variant < 3) bad[m.length * (variant + 1) / 4] ^= 1;
            else if (variant == 3) bad = Arrays.copyOf(m, m.length - 2);
            else if (variant == 4) bad = new byte[] {(byte) 0xff};
            else bad = null;
            byte[] x = bad;
            rejected(null, () -> to.step(x), "message " + n + " altered " + variant);
            rejected("handshake already failed", () -> to.step(m), "failed for good");
            ok(to.channel() == null, "no channel");
        }
        for (int n = 1; n <= 4; n++) {                                                     // replayed: the next step gets the old message again
            Two t = two(k);
            byte[] m = t.upTo(n);
            Link to = n % 2 == 1 ? t.a : t.b;
            to.step(m);
            rejected(null, () -> to.step(m), "message " + n + " twice");
        }
        Two done = two(k).open();
        refused(OsfException.class, "unexpected message", () -> done.a.step(new byte[1]), "after the end");
        refused(OsfException.class, "unexpected message", () -> two(k).b.step(new byte[1]), "step before hello");
        refused(OsfException.class, null, () -> two(k).a.hello(), "hello on the wrong side");
        // Messages of another handshake with the same key.
        Two x = two(k), y = two(k);
        byte[] foreign = y.upTo(2);
        x.upTo(2);
        rejected(null, () -> x.b.step(foreign), "answer of another handshake");

        rejected("request not authentic", () -> Link.accept(Osf.newKey(), "기지", "drone-7").step(two(k).b.hello()), "wrong key");
        rejected("wrong suite or identity", () -> Link.accept(k, "기지", "drone-8").step(two(k).b.hello()), "wrong peer");
        rejected("wrong suite or identity", () -> two(k).a.step(request(k, "X25519MLKEM768", repeat("ab", 32))), "wrong suite");
        rejected("malformed", () -> two(k).a.step(request(k, "X25519", repeat("00", 32))), "public key of small order");
        rejected("malformed", () -> two(k).a.step(request(k, "X25519", repeat("ab", 31))), "short public key");
        // A peer with the right keys and a wrong prediction.
        for (int late : new int[] {-1, 0, 5000}) {
            Two t = two(k);
            t.upTo(3);
            long now = System.currentTimeMillis() + late;
            rejected("prediction does not match", () -> t.a.step(Crypto.utf8(t.b.seal(t.b.hsB, 3, now + "|" + repeat("0", 64)))), "wrong prediction");
        }
        // A lost message: the side that waits gives up after 30 s.
        Two lost = two(k);
        byte[] m2 = lost.upTo(2);
        lost.b.start -= 30_001;
        rejected("handshake took too long", () -> lost.b.step(m2), "lost message");
        // Relay limit: both round trips are slow.
        Two slow = new Two(k, new Link.Options().maxRttMs(15));
        rejected("round trip too long (possible relay)", () -> {
            byte[] m = slow.b.hello();
            for (Link s = slow.a; m != null; s = s == slow.a ? slow.b : slow.a) { Thread.sleep(20); m = s.step(m); }
        }, "relay limit");
        // One slow round trip is tolerated: the shorter one counts.
        Two uneven = two(k);
        byte[] m = uneven.b.hello();
        Thread.sleep(300);
        for (Link s = uneven.a; m != null; s = s == uneven.a ? uneven.b : uneven.a) m = s.step(m);
        ok(uneven.b.rttMs() < 300 && uneven.clocksAgree(), "clock after a slow start");
        for (String[] id : new String[][] {{"a", "a"}, {"", "b"}, {"a|b", "c"}, {"a\n", "b"}, {null, "b"}, {"a", repeat("x", 129)}, {"\ud800", "b"}}) {
            refused(IllegalArgumentException.class, null, () -> Link.connect(k, id[0], id[1]), "bad device id");
        }
        ok(Link.connect(k, repeat("😀", 128), "b") != null, "128 characters are fine");
    }

    /** First message with a correct tag and any suite and public key. */
    static byte[] request(String k, String suite, String publicKey) {
        String nb = repeat("cd", 32), m = "1|" + suite + "|기지|drone-7|" + nb + "|5|" + publicKey;
        return Crypto.utf8(LoginClient.json("m", m, "tag", Osf.tag(k, 5, nb, "link1", Crypto.shaHex(m))));
    }

    static void channel() throws Exception {
        String k = Osf.newKey();
        Two t = new Two(k, new Link.Options().deltaMs(60_000)).open();          // this part tests everything except freshness
        Channel a = t.a.channel(), b = t.b.channel();
        int count = 3000;
        List<byte[]> frames = new ArrayList<>();
        List<Integer> order = new ArrayList<>();
        for (int i = 0; i < count; i++) { frames.add(a.seal("m" + i)); order.add(i); }
        // Lost: every fifth. Reordered: shuffled in groups of 500. Repeated: every frame delivered is delivered again later.
        for (int i = 0; i < count; i += 500) Collections.shuffle(order.subList(i, i + 500), new Random(7));
        boolean good = true;
        for (int i : order) if (i % 5 != 0) good &= Crypto.text(b.open(frames.get(i))).equals("m" + i);
        ok(good, "frames with loss and reordering");
        int replays = 0;
        for (int i : order) if (i % 5 != 0 || i < count - 1 - 1024) {
            try { b.open(frames.get(i)); } catch (OsfException.Rejected e) { if (e.reason().equals("replay")) replays++; }
        }
        int expected = 0;
        for (int i = 0; i < count; i++) if (i % 5 != 0 || i < count - 1 - 1024) expected++;
        ok(replays == expected, "every replay refused: " + replays + " of " + expected);
        ok(Crypto.text(b.open(frames.get(count - 5))).equals("m" + (count - 5)), "late frame inside the window");

        byte[] f = a.seal(new byte[] {9}, 200);
        for (int i = 0; i < f.length; i++) for (int bit : new int[] {1, 128}) {
            byte[] bad = f.clone();
            bad[i] ^= (byte) bit;
            rejected(null, () -> b.open(bad), "altered frame byte " + i);
        }
        for (int i = 0; i < f.length; i++) {
            byte[] cut = Arrays.copyOf(f, i);
            rejected(i < 34 ? "malformed" : "forged", () -> b.open(cut), "cut frame " + i);
        }
        rejected("malformed", () -> b.open(null), "null frame");
        Channel.Frame got = b.openTyped(f);
        ok(got.type() == 200 && got.data()[0] == 9, "type");
        rejected("forged", () -> a.open(a.seal("x")), "reflection");
        rejected("forged", () -> new Two(k, new Link.Options().deltaMs(60_000)).open().b.channel().open(a.seal("x")), "frame of another link");
        byte[] back = b.seal("");
        ok(a.open(back).length == 0, "other direction, empty");
        refused(IllegalArgumentException.class, null, () -> a.seal(new byte[0], 256), "type range");
        byte[] same = a.seal("once");
        ok(once(() -> { try { b.open(same); return true; } catch (OsfException.Rejected e) { return false; } }) == 1, "concurrent replay");
        List<byte[]> many = Collections.synchronizedList(new ArrayList<>());
        ok(once(() -> { for (int i = 0; i < 200; i++) many.add(a.seal("x")); return true; }) == 16
            && many.stream().map(x -> Crypto.u64(x, 2)).distinct().count() == 3200, "sequence numbers are unique across threads");

        Two old = new Two(k, new Link.Options().deltaMs(50)).open();
        byte[] late = old.a.channel().seal("x");
        Thread.sleep(120);
        rejected("stale", () -> old.b.channel().open(late), "stale");
        Two brief = new Two(k, new Link.Options().activeMs(1000)).open();
        byte[] last = brief.a.channel().seal("x");
        Thread.sleep(1100);
        rejected("expired", () -> brief.b.channel().open(last), "expired");
        refused(OsfException.class, "channel expired: make a new link", () -> brief.a.channel().seal("x"), "expired sender");
        byte[] fresh = a.seal("x");
        b.close();
        rejected("expired", () -> b.open(fresh), "closed");
        refused(OsfException.class, null, () -> b.seal("x"), "closed sender");
    }

    // -- meeting ---------------------------------------------------------------------------------------------------

    static final String GONE = "the planets are gone";

    static final class Pair {
        final Meeting b, a;
        final List<byte[]> log = new ArrayList<>();
        Pair(Meeting b, Meeting a) { this.b = b; this.a = a; }
        Pair(String k, Meeting.Options o) { this(Meeting.request(k, "이순신", "정문", "열기", new byte[0], o), Meeting.accept(k, "정문", "이순신", Set.of("열기"), o)); }
        /** Delivers messages up to number `n` and returns that message without delivering it (null: run to the end). */
        byte[] upTo(int n) {
            byte[] m = b.start();
            for (int i = 1; m != null; i++) {
                log.add(m);
                if (i == n) return m;
                m = (i % 2 == 1 ? a : b).step(m);
            }
            return null;
        }
        Pair meet() { upTo(99); return this; }
        /** One message each way. */
        boolean talk(String text) { return Crypto.text(a.hear(b.say(text))).equals(text) && Crypto.text(b.hear(a.say(text))).equals(text); }
    }

    static Pair met(String k) { return new Pair(k, new Meeting.Options()).meet(); }

    static Object field(Object o, String name) throws ReflectiveOperationException {
        var f = o.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return f.get(o);
    }

    /** Pretends that the last valid message came earlier. */
    static void silence(Meeting m, double ms) throws ReflectiveOperationException {
        var f = Meeting.class.getDeclaredField("heard");
        f.setAccessible(true);
        f.setDouble(m, f.getDouble(m) - ms);
    }

    static void gone(Meeting m, byte[] message, String what) {
        ok(!m.alive(), what + ": alive");
        for (Act f : List.<Act>of(m::start, () -> m.step(message), () -> m.say("x"), () -> m.hear(message), m::finish)) rejected(GONE, f, what);
    }

    static void meeting() throws Exception {
        String k = Osf.newKey();
        // Every act has its own two planets; a message of another meeting is refused and does not end this one.
        Pair one = met(k), two = met(k), other = met(Osf.newKey());
        Set<String> all = new java.util.HashSet<>();
        for (Pair p : List.of(one, two, other)) {
            ok(p.b.planets().equals(p.a.planets()) && p.a.ready() && p.b.ready() && p.a.alive() && p.b.alive() && p.log.size() == 7, "meeting");
            all.addAll(p.b.planets());
        }
        ok(all.size() == 6, "six planets");
        byte[] f = one.b.say("x");
        for (Pair p : List.of(two, other)) {
            rejected("forged", () -> p.a.hear(f), "message of another meeting");
            ok(p.a.alive(), "still alive");
        }
        ok(Crypto.text(one.a.hear(f)).equals("x"), "say and hear");
        rejected("replay", () -> one.a.hear(f), "message twice");
        for (int i = 0; i < 200; i++) rejected(null, () -> one.a.hear(Crypto.random(60)), "garbage");
        byte[] altered = one.b.say("x");
        altered[altered.length - 1] ^= 1;
        rejected("forged", () -> one.a.hear(altered), "altered");
        rejected("malformed", () -> one.a.hear(null), "nothing");
        for (int type : new int[] {1, 3, 255}) {
            byte[] odd = ((Channel) field(one.b, "channel")).seal(new byte[] {1, 'x'}, type);
            rejected("malformed", () -> one.a.hear(odd), "frame type " + type);
        }
        refused(OsfException.class, "the planets have met: use say() and hear()", () -> one.a.step(one.b.say("x")), "step after the meeting");
        ok(one.talk("still here"), "refused messages do not end it");
        Pair slow = new Pair(k, new Meeting.Options().deltaMs(100)).meet();
        byte[] late = slow.b.say("x");
        Thread.sleep(200);
        rejected("stale", () -> slow.a.hear(late), "stale");
        ok(slow.a.alive(), "stale does not end it");

        // One use; nothing is kept after the end.
        byte[] order = Crypto.utf8("{\"amount\":500}");
        Pair pay = new Pair(Meeting.request(k, "이순신", "은행", "송금", order), Meeting.accept(k, "은행", "이순신", List.of("조회", "송금")));
        order[0] = 0;                                    // the caller's array may change after the call
        ok(pay.a.act() == null && pay.a.data().length == 0 && pay.a.planets() == null && !pay.a.ready() && !pay.a.alive(), "before the meeting");
        pay.meet();
        ok(pay.a.act().equals("송금") && Crypto.text(pay.a.data()).equals("{\"amount\":500}"), "act and data");
        Channel[] ch = {(Channel) field(pay.a, "channel"), (Channel) field(pay.b, "channel")};
        List<byte[]> keys = new ArrayList<>();
        for (Channel c : ch) for (String n : new String[] {"sendKey", "receiveKey"}) keys.add((byte[]) field(c, n));
        List<String> planets = pay.a.planets();
        byte[] spare = pay.b.say("again"), done = pay.a.finish("완료");
        gone(pay.a, spare, "after finish");
        ok(pay.b.alive() && Crypto.text(pay.b.hear(done)).equals("완료"), "final message");
        gone(pay.b, done, "after the final message");
        ok(pay.a.planets().equals(planets) && pay.b.planets().equals(planets), "addresses stay readable");
        for (Channel c : ch) for (String n : new String[] {"sendKey", "receiveKey", "sendToken", "receiveToken"}) ok(field(c, n) == null, n + " forgotten");
        for (byte[] x : keys) ok(x.length == 32 && Arrays.equals(x, new byte[32]), "key overwritten");
        for (Meeting m : List.of(pay.a, pay.b)) ok(field(m, "link") == null && field(m, "channel") == null, "nothing kept");
        Pair race = met(k);
        ok(once(() -> { try { race.a.finish(); return true; } catch (OsfException.Rejected e) { return false; } }) == 1, "one final message");
        two.a.end();
        two.a.end();
        gone(two.a, f, "after end");
        Pair early = new Pair(k, new Meeting.Options());
        early.upTo(3);
        Link half = (Link) field(early.a, "link");
        early.a.end();
        gone(early.a, early.log.get(2), "ended during the handshake");
        ok(half.hsA == null && half.hsB == null && field(half, "token1") == null, "handshake forgotten");

        // Same planets for the whole act; silence and age end it.
        Pair quiet = new Pair(k, new Meeting.Options().idleMs(300)).meet();
        planets = quiet.b.planets();
        for (int i = 0; i < 4; i++) {                    // longer than the limit in total
            Thread.sleep(100);
            ok(quiet.talk("" + i), "every message counts");
        }
        ok(quiet.a.planets().equals(planets) && quiet.b.planets().equals(planets), "same planets");
        byte[] last = quiet.b.say("late");
        Thread.sleep(350);
        gone(quiet.a, last, "idle");
        Pair waiting = new Pair(k, new Meeting.Options().idleMs(100));
        byte[] seventh = waiting.upTo(7);
        Thread.sleep(150);
        gone(waiting.a, seventh, "idle before the act");
        Pair usual = met(k), patient = new Pair(k, new Meeting.Options().idleMs(Double.POSITIVE_INFINITY)).meet();
        silence(usual.a, 50_000);
        silence(patient.a, 1e9);
        ok(usual.a.alive() && patient.a.alive() && patient.talk("x"), "limits not reached");
        silence(usual.a, 10_001);
        ok(!usual.a.alive(), "60 seconds is the default");
        Pair old = new Pair(k, new Meeting.Options().idleMs(Double.POSITIVE_INFINITY).activeMs(1000)).meet();
        ok(old.a.alive() && old.b.alive(), "active");
        Thread.sleep(1100);
        gone(old.a, f, "active time over");
        gone(old.b, f, "active time over");

        // A recorded meeting is useless.
        Meeting door = Meeting.accept(k, "정문", "이순신", Set.of("열기"));
        door.step(one.log.get(0));                       // anybody can repeat the first message
        rejected(null, () -> door.step(one.log.get(2)), "recorded meeting");
        ok(!door.ready(), "not ready");
        gone(door, one.log.get(2), "after a failed handshake");

        // Wrong key, partner or act.
        for (String[] w : new String[][] {{Osf.newKey(), "이순신", "열기", "request not authentic"}, {k, "김좌진", "열기", "wrong suite or identity"}, {k, "이순신", "관리", "act not allowed"}}) {
            Pair p = new Pair(Meeting.request(w[0], w[1], "정문", w[2]), Meeting.accept(k, "정문", "이순신", Set.of("열기")));
            rejected(w[3], p::meet, w[3]);
            ok(!p.a.ready() && p.a.act() == null, "nothing accepted");
            gone(p.a, f, w[3]);
        }
        // Message 7: a damaged one does not end the meeting, a malformed one from the peer does.
        Pair hurt = new Pair(k, new Meeting.Options());
        byte[] act = hurt.upTo(7), bad = act.clone();
        bad[40] ^= 1;
        rejected("forged", () -> hurt.a.step(bad), "damaged act");
        refused(OsfException.class, "the planets have not met yet", () -> hurt.a.say("x"), "say before the act");
        ok(hurt.a.step(act) == null && hurt.a.ready() && hurt.talk("x"), "act after a damaged one");
        byte[] name = Crypto.utf8("열기"), tooLong = new byte[66];
        Arrays.fill(tooLong, (byte) 'x');
        tooLong[0] = 65;
        byte[][] contents = {Crypto.concat(new byte[] {6}, name), {}, {0}, Crypto.concat(new byte[] {7}, name), Crypto.concat(new byte[] {-1}, name), tooLong, {2, (byte) 0xff, (byte) 0xff}};
        for (int i = 0; i < contents.length; i++) {
            Pair p = new Pair(k, new Meeting.Options());
            p.upTo(7);
            byte[] m = ((Channel) field(p.b, "channel")).seal(contents[i], i == 0 ? 0 : 1);
            rejected("malformed", () -> p.a.step(m), "malformed act " + i);
            ok(!p.a.ready(), "not ready");
            gone(p.a, m, "malformed act " + i);
        }

        // Misuse.
        for (String x : new String[] {"", repeat("가", 22), "\ud800"}) refused(IllegalArgumentException.class, null, () -> Meeting.request(k, "b", "a", x), "bad act name");
        String longest = repeat("x", 64);
        Pair most = new Pair(Meeting.request(k, "b", "a", longest), Meeting.accept(k, "a", "b", Set.of(longest))).meet();
        ok(most.a.act().equals(longest), "64 bytes are fine");
        refused(OsfException.class, "the planets have not met yet", () -> Meeting.request(k, "b", "a", "x").say("early"), "say before the meeting");
        refused(OsfException.class, null, () -> Meeting.accept(k, "a", "b", Set.of("x")).start(), "start on the wrong side");
    }

    // -- login by meeting --------------------------------------------------------------------------------------------

    static final String BANK = "https://bank.example";

    /** One whole login or other act: session of the act, null if there is none. */
    static String act(LoginServer s, String key, String user, String site, String act, List<String> acts) {
        Pair p = new Pair(Meeting.request(key, user, site, act), s.meet(user, acts)).meet();
        ok(s.holds(p.a) || !s.isEnrolled(user), "holds");
        String token = s.session(p.a);
        p.b.hear(p.a.finish());
        ok(!p.a.alive() && !p.b.alive() && !s.holds(p.a) && s.session(p.a) == null, "nothing after the end");
        return token;
    }
    static String login(LoginServer s, String key) { return act(s, key, "이순신", BANK, "login", List.of("login")); }

    static void loginByMeeting() throws Exception {
        LoginServer[] srv = new LoginServer[1];
        boolean[] during = new boolean[1];
        Store real = Store.inMemory();
        Store hook = (Store) java.lang.reflect.Proxy.newProxyInstance(OsfTest.class.getClassLoader(), new Class<?>[] {Store.class}, (p, m, a) -> {
            if (m.getName().equals("put") && a[0].equals("sess") && during[0]) srv[0].replaceKey("이순신");
            return m.invoke(real, a);
        });
        LoginServer s = srv[0] = new LoginServer(Osf.newKey(), hook).withSite(BANK);
        String k = s.enroll("이순신"), longest = "가".repeat(128), k2 = s.enroll(longest);
        ok("이순신".equals(s.whoami(login(s, k))), "login by meeting");
        ok(longest.equals(s.whoami(act(s, k2, longest, BANK, "login", List.of("login")))), "longest name");
        ok(act(s, k, "이순신", BANK, "transfer", List.of("login", "transfer")) == null, "another act gives no session");

        rejected("request not authentic", () -> login(s, Osf.newKey()), "wrong key");
        rejected("request not authentic", () -> act(s, k, "김좌진", BANK, "login", List.of("login")), "unknown user");
        rejected("wrong suite or identity", () -> act(s, k, "이순신", "https://evil.example", "login", List.of("login")), "made for another site");
        rejected("act not allowed", () -> act(s, k, "이순신", BANK, "transfer", List.of("login")), "act not allowed");
        for (String bad : new String[] {null, "", "a|b", "a\nb", "x".repeat(129), "\ud800", BANK}) rejected("malformed", () -> s.meet(bad), "name " + bad);
        refused(OsfException.class, null, () -> new LoginServer(Osf.newKey()).meet("이순신"), "server without a site");
        Meeting plain = met(k).a;
        ok(!s.holds(plain) && s.session(plain) == null, "a meeting that this server did not make");
        Meeting early = s.meet("이순신");
        ok(!s.holds(early) && s.session(early) == null, "before the planets have met");

        // An act begun with the old key must not be carried out after the key was replaced or the user removed.
        Pair p = new Pair(Meeting.request(k, "이순신", BANK, "transfer"), s.meet("이순신", Set.of("transfer"))).meet();
        ok(s.holds(p.a), "holds before the key is replaced");
        String fresh = s.replaceKey("이순신");
        ok(!s.holds(p.a) && p.a.alive(), "does not hold with the old key");
        during[0] = true;
        ok(login(s, fresh) == null, "key replaced while the session is stored");
        during[0] = false;
        String last = s.replaceKey("이순신");
        Pair q = new Pair(Meeting.request(last, "이순신", BANK, "login"), s.meet("이순신")).meet();
        s.remove("이순신");
        ok(!s.holds(q.a) && s.session(q.a) == null, "removed user");

        // The server's limit for the age of a message holds unless the options name another one.
        LoginServer strict = new LoginServer(Osf.newKey(), Store.inMemory(), 50, 60_000).withSite(BANK);
        String ks = strict.enroll("이순신");
        for (int i = 0; i < 3; i++) {
            Meeting.Options o = i == 0 ? new Meeting.Options() : new Meeting.Options().idleMs(30_000);
            if (i == 2) o.deltaMs(5000);
            Pair w = new Pair(Meeting.request(ks, "이순신", BANK, "login"), strict.meet("이순신", List.of("login"), o)).meet();
            byte[] late = w.b.say("x");
            Thread.sleep(120);
            if (i == 2) ok(w.a.hear(late).length == 1, "limit from the options");
            else rejected("stale", () -> w.a.hear(late), "limit of the server");
        }

        LoginServer brief = new LoginServer(Osf.newKey(), real, 5000, 1).withSite(BANK);      // expired sessions are cleaned up
        String kb = brief.enroll("김좌진");
        String t = act(brief, kb, "김좌진", BANK, "login", List.of("login"));
        Thread.sleep(20);
        ok(t != null && brief.whoami(t) == null, "session expires");
    }

    // -- storage planet --------------------------------------------------------------------------------------------

    /** A meeting about a packed file, and what it takes to read a piece. */
    static final class Visit {
        final Visitor v;
        final Pair p;
        final StoragePlanet planet;
        Visit(StoragePlanet planet, String k, byte[] file, String who, String key) throws IOException {
            Path f = Files.createTempFile("osf-", ".bin");
            Files.write(f, file);
            v = new Visitor(Files.newByteChannel(f, java.nio.file.StandardOpenOption.READ, java.nio.file.StandardOpenOption.DELETE_ON_CLOSE));
            this.planet = planet;
            p = new Pair(v.meeting(key, who, "이순신"), planet.meeting(k, "이순신")).meet();
        }
        byte[] read(long i) throws IOException { return v.read(p.b, i, planet.answer(p.a, v.ask(p.b, i))); }
    }

    static byte[] pack(StoragePlanet p, byte[] data) throws IOException {
        var out = new java.io.ByteArrayOutputStream();
        ok(p.pack(new java.io.ByteArrayInputStream(data), out) == data.length, "packed length");
        return out.toByteArray();
    }

    static void storage() throws Exception {
        String k = Osf.newKey();
        final int piece = StoragePlanet.PIECE, sealed = piece + 16;
        byte[] last = null;
        for (int size : new int[] {0, 1, piece - 1, piece, piece + 1, 2 * piece, 2 * piece + 1234}) {
            byte[] data = last = Crypto.random(size);
            StoragePlanet p = new StoragePlanet(size, 60_000, "ET");
            Visit w = new Visit(p, k, pack(p, data), "ET", k);
            var all = new java.io.ByteArrayOutputStream();
            for (long i = 0; i < w.v.pieces(); i++) all.write(w.read(i));
            ok(java.util.Arrays.equals(all.toByteArray(), data) && java.util.Arrays.equals(w.v.id(), p.id()) && w.v.pieces() == Math.max(1, (size + piece - 1) / piece), "stored " + size);
            for (long i : new long[] {-1, w.v.pieces()}) refused(IllegalArgumentException.class, "no such piece", () -> w.read(i), "piece " + i);
            w.v.close();
        }
        byte[] data = last;
        StoragePlanet p = new StoragePlanet(data.length, 60_000, "ET"), other = new StoragePlanet(1, 60_000, "ET");
        byte[] file = pack(p, data);
        rejected("wrong suite or identity", () -> new Visit(p, k, file, "김좌진", k), "another name");
        rejected("request not authentic", () -> new Visit(p, k, file, "ET", Osf.newKey()), "another key");
        // The id may be public: another partner of the owner must not get the keys, nor the recipient those of another planet.
        for (Object[] c : new Object[][] {{"김좌진", StoragePlanet.ACT, p.id(), 8}, {"ET", "열기", p.id(), 8}, {"ET", StoragePlanet.ACT, other.id(), 8}, {"ET", StoragePlanet.ACT, p.id(), 7}}) {
            String act = (String) c[1];
            Pair q = new Pair(Meeting.request(k, (String) c[0], "이순신", act, (byte[]) c[2]), Meeting.accept(k, "이순신", (String) c[0], Set.of(act))).meet();
            rejected("malformed", () -> p.answer(q.a, q.b.say(new byte[(Integer) c[3]])), "wrong question " + c[0]);
            ok(!q.a.alive(), "ended");
        }
        byte[] altered = file.clone(), swapped = file.clone();
        altered[100] ^= 1;
        System.arraycopy(file, 24, swapped, 24 + sealed, sealed);
        System.arraycopy(file, 24 + sealed, swapped, 24, sealed);
        Map<byte[], Integer> bad = new java.util.IdentityHashMap<>();
        bad.put(altered, 0);
        bad.put(swapped, 0);
        bad.put(java.util.Arrays.copyOf(file, 24 + 2 * sealed), 1);
        bad.put(java.util.Arrays.copyOf(file, file.length - 1), 2);
        bad.put(java.util.Arrays.copyOf(file, file.length + 1), 2);
        bad.put(java.util.Arrays.copyOf(file, 24), 0);
        for (var b : bad.entrySet()) {
            Visit w = new Visit(p, k, b.getKey(), "ET", k);
            rejected("wrong key, altered or truncated file", () -> w.read(b.getValue()), "damaged file");
            w.v.close();
        }
        for (byte[] b : List.of(new byte[0], java.util.Arrays.copyOf(file, 23), new byte[100])) rejected("not a storage planet", () -> new Visit(p, k, b, "ET", k), "format");

        String text = p.save(k);
        StoragePlanet q = StoragePlanet.load(k, text);
        Visit w = new Visit(q, k, file, "ET", k);
        ok(java.util.Arrays.equals(w.read(2), java.util.Arrays.copyOfRange(data, 2 * piece, data.length)) && q.size() == p.size() && q.endsMs() == p.endsMs() && q.recipient().equals("ET"), "saved and loaded");
        rejected(null, () -> StoragePlanet.load(Osf.newKey(), text), "loaded with another key");
        byte[] seed = (byte[]) field(q, "seed");
        q.end();
        rejected("the planet is gone", () -> w.read(0), "ended early");
        ok(!w.p.a.alive() && !q.alive() && java.util.Arrays.equals(seed, new byte[32]), "nothing is left");
        rejected("the planet is gone", () -> q.save(k), "saved after the end");
        w.v.close();
        refused(OsfException.class, "the planet is already loaded", () -> pack(p, data), "loaded twice");
        refused(OsfException.class, "the planet is too small for this data", () -> pack(new StoragePlanet(3, 1000, "ET"), new byte[4]), "too much");
        refused(OsfException.class, "load the planet with pack() before saving it", () -> other.save(k), "saved before it was loaded");
        for (Act f : List.<Act>of(() -> new StoragePlanet(-1, 1, "ET"), () -> new StoragePlanet(1, 0, "ET"), () -> new StoragePlanet(1, 1, ""), () -> new StoragePlanet(1, 1, "a|b"), () -> new StoragePlanet(1L << 53, 1, "ET")))
            refused(IllegalArgumentException.class, "bad size, life or recipient", f, "bad planet");

        StoragePlanet slow = new StoragePlanet(1, 60_000, "ET");
        var end = StoragePlanet.class.getDeclaredField("end");
        end.setAccessible(true);
        end.setDouble(slow, 0);
        ok(!slow.alive(), "the clock was set back during its life");
        StoragePlanet brief = new StoragePlanet(1, 1500, "ET");
        Visit b = new Visit(brief, k, pack(brief, new byte[] {7}), "ET", k);
        String saved = brief.save(k);
        ok(b.read(0)[0] == 7, "before the end of its life");
        sleepUntil(brief.endsMs() + 20);
        rejected("the planet is gone", () -> b.read(0), "after its life");
        rejected("the planet is gone", () -> StoragePlanet.load(k, saved), "loaded after its life");
        b.v.close();

        StoragePlanet.Space s = new StoragePlanet.Space(100);
        StoragePlanet big = s.create(60, 60_000, "ET");
        refused(OsfException.class, "not enough space left", () -> s.create(41, 1000, "ET"), "space");
        ok(s.free() == 40, "40 bytes free");
        big.end();
        ok(s.free() == 100 && Math.round(new StoragePlanet(100_000_000_000_000L, 1, "ET").radius()) == 28794, "space given back, radius");
    }

    // --------------------------------------------------------------------------------------------------------------

    static int run(Path vectors) throws Exception {
        Map<String, Act> parts = new LinkedHashMap<>();
        parts.put("known answers", () -> knownAnswers(vectors));
        parts.put("data", OsfTest::data);
        parts.put("passwords", OsfTest::passwords);
        parts.put("files", OsfTest::files);
        parts.put("json", OsfTest::json);
        parts.put("transactions", OsfTest::transactions);
        parts.put("login", OsfTest::login);
        parts.put("http", OsfTest::http);
        parts.put("handshake", OsfTest::handshake);
        parts.put("channel", OsfTest::channel);
        parts.put("meeting", OsfTest::meeting);
        parts.put("login by meeting", OsfTest::loginByMeeting);
        parts.put("storage", OsfTest::storage);
        ExecutorService ex = Executors.newFixedThreadPool(4);
        Map<String, Future<?>> running = new LinkedHashMap<>();
        parts.forEach((name, f) -> running.put(name, ex.submit(() -> { f.run(); return null; })));
        for (Map.Entry<String, Future<?>> r : running.entrySet()) {
            try {
                r.getValue().get();
            } catch (Exception e) {
                ok(false, r.getKey() + " stopped: " + e.getCause());
                e.getCause().printStackTrace(System.out);
            }
        }
        ex.shutdown();
        System.out.println("java " + Runtime.version().feature() + ": " + CHECKS + " checks, " + FAILED + " failed");
        return FAILED.get();
    }

    /** For `mvn test`. */
    public void testAll() throws Exception {
        if (run(Path.of("..", "kat", "vectors.json")) != 0) throw new AssertionError("see the output above");
    }

    public static void main(String[] args) throws Exception { System.exit(run(Path.of(args[0])) == 0 ? 0 : 1); }
}
