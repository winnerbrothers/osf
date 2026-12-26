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

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The Java side of the cross-language tests. Same protocols as interop/peer.*, interop/meet.*, interop/call.* and interop/fuzz.*:
 *
 * peer connect|accept KEY ME PEER   one side of a link over stdin/stdout, one hex message per line, then 5 frames each way
 * meet request|accept KEY ME PEER   one side of a meeting for the act 열기 the same way, then one message each way and a final one
 * login KEY USER SITE               the server's side of a login by meeting, for a user with this key
 * pack|own|visit KEY FILE           storage planet, see interop/store.py
 * call JSON                         one function call [name, arguments...], result as JSON
 * fuzz FILE                         accept (1) or refuse (0) for every case in the file
 * serve USER KEY                    login server: a JSON line [user, nonce] gives a challenge, an answer gives [session user]
 */
public final class Interop {
    private Interop() {}

    public static void main(String[] a) throws IOException {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        switch (a[0]) {
            case "peer" -> peer(in, a[1], a[2], a[3], a[4]);
            case "meet" -> meet(in, a[1].equals("request"), a[2], a[3], a[4]);
            case "login" -> login(in, a[1], a[2], a[3]);
            case "pack", "own", "visit" -> store(in, a[0], a[1], Path.of(a[2]));
            case "enc" -> Osf.encryptFile(a[1], Path.of(a[2]), Path.of(a[3]));
            case "dec" -> Osf.decryptFile(a[1], Path.of(a[2]), Path.of(a[3]));
            case "call" -> print(Osf.canonicalTx(call((List<?>) Json.parse(a[1]))));
            case "fuzz" -> fuzz((Map<?, ?>) Json.parse(Files.readString(Path.of(a[1]))));
            case "serve" -> serve(in, a[1], a[2]);
            default -> throw new IllegalArgumentException(a[0]);
        }
    }

    private static void print(String line) {
        byte[] b = Crypto.utf8(line + "\n");
        System.out.write(b, 0, b.length);
        System.out.flush();
    }

    private static void peer(BufferedReader in, String role, String key, String me, String peer) throws IOException {
        Link l = role.equals("connect") ? Link.connect(key, me, peer) : Link.accept(key, me, peer);
        if (role.equals("connect")) print(Crypto.hex(l.hello()));
        while (l.channel() == null) {
            byte[] m = l.step(Crypto.unhex(in.readLine().trim()));
            if (m != null) print(Crypto.hex(m));
        }
        byte[] last = null;
        for (int i = 0; i < 5; i++) {
            print(Crypto.hex(l.channel().seal(me + ":" + i)));
            last = Crypto.unhex(in.readLine().trim());
            if (!Crypto.text(l.channel().open(last)).equals(peer + ":" + i)) throw new IllegalStateException("wrong text");
        }
        try {
            l.channel().open(last);
            throw new IllegalStateException("replay accepted");
        } catch (OsfException.Rejected e) {
            System.err.println("ok " + l.channel().session());
        }
    }

    private static void meet(BufferedReader in, boolean asks, String key, String me, String peer) throws IOException {
        Meeting m = asks ? Meeting.request(key, me, peer, "열기", Crypto.utf8("문 1")) : Meeting.accept(key, me, peer, List.of("열기"));
        if (asks) print(Crypto.hex(m.start()));
        while (!m.ready()) {
            byte[] out = m.step(Crypto.unhex(in.readLine().trim()));
            if (out != null) print(Crypto.hex(out));
        }
        if (asks) {
            print(Crypto.hex(m.say("하나")));
            hear(m, in, "둘");
            hear(m, in, "완료");
        } else {
            if (!m.act().equals("열기") || !Crypto.text(m.data()).equals("문 1")) throw new IllegalStateException("wrong act or data");
            hear(m, in, "하나");
            print(Crypto.hex(m.say("둘")));
            print(Crypto.hex(m.finish("완료")));
        }
        if (m.alive()) throw new IllegalStateException("alive after the final message");
        System.err.println("ok " + String.join(",", m.planets()));
    }

    private static void store(BufferedReader in, String role, String key, Path file) throws IOException {
        Path saved = Path.of(file + ".planet");
        byte[] data = new byte[0];
        if (role.equals("pack")) {
            data = Crypto.random(2_500_000);
            StoragePlanet p = new StoragePlanet(data.length, 60_000, "ET");
            try (var out = Files.newOutputStream(file)) {
                p.pack(new java.io.ByteArrayInputStream(data), out);
            }
            Files.writeString(saved, p.save(key));
        } else {
            boolean own = role.equals("own");
            StoragePlanet p = own ? StoragePlanet.load(key, Files.readString(saved)) : null;
            Visitor v = own ? null : Visitor.open(file);
            Meeting m = own ? p.meeting(key, "이순신") : v.meeting(key, "ET", "이순신");
            if (!own) print(Crypto.hex(m.start()));
            while (!m.ready()) {
                byte[] out = m.step(Crypto.unhex(in.readLine().trim()));
                if (out != null) print(Crypto.hex(out));
            }
            for (int i = 0; i < 3; i++) {
                if (!own) print(Crypto.hex(v.ask(m, i)));
                byte[] got = Crypto.unhex(in.readLine().trim());
                if (own) print(Crypto.hex(p.answer(m, got)));
                else data = Crypto.concat(data, v.read(m, i, got));
            }
        }
        System.err.println(role.equals("own") ? "ok" : "ok " + Crypto.hex(Crypto.sha256(data)));
    }

    private static void login(BufferedReader in, String key, String user, String site) throws IOException {
        LoginServer srv = new LoginServer(Osf.newKey()).withSite(site);
        srv.enroll(user, key);
        Meeting m = srv.meet(user);
        while (!m.ready()) {
            byte[] out = m.step(Crypto.unhex(in.readLine().trim()));
            if (out != null) print(Crypto.hex(out));
        }
        String session = srv.session(m);
        if (!user.equals(srv.whoami(session))) throw new IllegalStateException("no session");
        print(Crypto.hex(m.finish(session)));
    }

    private static void hear(Meeting m, BufferedReader in, String text) throws IOException {
        if (!Crypto.text(m.hear(Crypto.unhex(in.readLine().trim()))).equals(text)) throw new IllegalStateException("wrong text");
    }

    private static Object call(List<?> f) {
        String[] s = new String[f.size() + 1];
        for (int i = 0; i < f.size(); i++) s[i] = f.get(i) instanceof String x ? x : null;
        if (s[s.length - 2] != null) s[s.length - 1] = "";                 // default context
        switch (s[0]) {
            case "encrypt": return Osf.encrypt(s[1], s[2], s[3]);
            case "decrypt": return Osf.decryptText(s[1], s[2], s[3]);
            case "sign": return Osf.sign(s[1], s[2]);
            case "verify": return Osf.verify(s[1], s[2], s[3]);
            case "lock": return Osf.lockKey(s[1], s[2]);
            case "unlock": return Osf.unlockKey(s[1], s[2]);
            case "answer": {                                              // user, key, fixed client nonce, challenge
                LoginClient c = new LoginClient(s[1], s[2]).withSite("https://example.com");
                c.start(s[3]);
                return Json.parse(c.answer(LoginServer.Challenge.fromJson(Osf.canonicalTx(f.get(4)))).toJson());
            }
            default: throw new IllegalArgumentException(s[0]);
        }
    }

    private static void fuzz(Map<?, ?> d) {
        String key = (String) d.get("key");
        StringBuilder out = new StringBuilder();
        for (Object c : (List<?>) d.get("cases")) {
            String kind = (String) ((List<?>) c).get(0), text = (String) ((List<?>) c).get(1);
            boolean good;
            try {
                good = switch (kind) {
                    case "verify" -> Osf.verify(key, "x", text);
                    case "decrypt" -> Osf.decrypt(key, text) != null;
                    case "key" -> Key.parse(text) != null;
                    default -> PlanetToken.parse(text) != null;
                };
            } catch (OsfException e) {
                good = false;
            }
            out.append(good ? '1' : '0');
        }
        print(out.toString());
    }

    private static void serve(BufferedReader in, String user, String key) throws IOException {
        LoginServer srv = new LoginServer(Osf.newKey()).withSite("https://example.com");
        srv.enroll(user, key);
        for (String line; (line = in.readLine()) != null; ) {
            if (Json.parse(line) instanceof List<?> hello) {
                print(srv.challenge((String) hello.get(0), (String) hello.get(1)).toJson());
            } else {
                List<Object> r = new ArrayList<>();
                r.add(srv.whoami(srv.login(LoginClient.Answer.fromJson(line))));
                print(Osf.canonicalTx(r));
            }
        }
    }
}
