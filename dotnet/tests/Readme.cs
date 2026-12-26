// OSF (Orbital State Function) for .NET 8+.
//
// Copyright (c) 2026 Winner Brothers Group. All rights reserved.
// Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
// PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
// Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
// requires a separate commercial license. See LICENSE-COMMERCIAL.md.
// https://github.com/winnerbrothers/osf

using PlanetOsf;

/// <summary>The C# blocks of README.md, compiled and run. Program.cs checks that the two are the same.</summary>
internal static class Readme
{
    public static async Task Run()
    {
        // README
        string key = Osf.NewKey();                                  // secret: keep it like a password
        string box = Osf.Encrypt(key, "hello");                     // text or byte[]
        Console.WriteLine(Osf.DecryptText(key, box));               // hello
        string backup = Osf.LockKey(key, "a long passphrase");      // for backups
        Console.WriteLine(Osf.UnlockKey(backup, "a long passphrase") == key);

        string token = Osf.Sign(key, "pay 100");
        Console.WriteLine(Osf.Verify(key, "pay 100", token));       // True
        Console.WriteLine(Osf.Verify(key, "pay 900", token));       // False
        Console.WriteLine(Osf.Verify(key, "pay 100", token, maxAgeMs: 60_000));   // True for one minute

        var server = new LoginServer(Osf.NewKey(), site: "https://example.com");   // this key encrypts the stored user keys
        string userKey = await server.EnrollAsync("이순신");         // give it to the user once, over https
        var client = new LoginClient("이순신", userKey, "https://example.com");      // on the user's device
        LoginChallenge challenge = await server.ChallengeAsync(client.Start());
        string? session = await server.LoginAsync(client.Answer(challenge));      // null if refused
        Console.WriteLine(await server.WhoamiAsync(session));       // 이순신

        var ask = Meeting.Request(userKey, me: "이순신", peer: "https://example.com", act: "login");   // on the user's device
        var answer = await server.MeetAsync("이순신");              // on the server
        byte[]? step = ask.Start();                                 // each message is one HTTP request or answer
        for (var turn = answer; step != null; turn = turn == answer ? ask : answer) step = turn.Step(step);
        string? ticket = await server.SessionAsync(answer);         // null if refused
        ask.Hear(answer.Finish());                                  // both planets are gone
        Console.WriteLine(await server.WhoamiAsync(ticket));        // 이순신

        var drone = Link.Connect(key, me: "drone-1", peer: "base");
        var ground = Link.Accept(key, me: "base", peer: "drone-1");
        byte[]? message = drone.Hello();
        for (var turn = ground; message != null; turn = turn == ground ? drone : ground) message = turn.Step(message);
        byte[] frame = drone.Channel!.Seal("battery 80%");
        Console.WriteLine(ground.Channel!.OpenText(frame));         // battery 80%

        var phone = Meeting.Request(key, me: "phone", peer: "door", act: "open", data: "room 3");
        var door = Meeting.Accept(key, me: "door", peer: "phone", allowedActs: ["open"]);
        byte[]? next = phone.Start();
        for (var turn = door; next != null; turn = turn == door ? phone : door) next = turn.Step(next);
        Console.WriteLine(door.Act);                                // open
        Console.WriteLine(door.HearText(phone.Say("two people")));  // two people
        Console.WriteLine(phone.HearText(door.Finish("opened")));   // opened
        Console.WriteLine(phone.Alive || door.Alive);               // False

        byte[] film = new byte[3_000_000];
        var planet = new StoragePlanet(film.Length, lifeMs: 8 * 3600_000, recipient: "ET");   // capacity, life, recipient
        using var packed = new MemoryStream();                      // or File.Create("film.osf")
        planet.Pack(new MemoryStream(film), packed);
        
        var visitor = new Visitor(packed);                          // on ET's device
        Meeting et = visitor.Meeting(key, me: "ET", owner: "이순신"), owner = planet.Meeting(key, me: "이순신");
        byte[]? go = et.Start();
        for (var turn = owner; go != null; turn = turn == owner ? et : owner) go = turn.Step(go);
        for (var i = 0; i < visitor.Pieces; i++)
        {
            var reply = planet.Answer(owner, visitor.Ask(et, i));   // one message each way for every MiB
            byte[] data = visitor.Read(et, i, reply);
        }
        planet.End();                                               // or 8 hours later: no copy can be decrypted any more
        Console.WriteLine(planet.Alive);                            // False
        // end
    }
    public const string Output = "hello|True|True|False|True|이순신|이순신|battery 80%|open|two people|opened|False|False";
}
