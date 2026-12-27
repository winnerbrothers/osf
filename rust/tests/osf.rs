use osf_core::*;
use serde_json::Value;

fn kat() -> Value { serde_json::from_str(include_str!("../../kat/vectors.json")).unwrap() }
fn s<'a>(v: &'a Value, k: &str) -> &'a str { v[k].as_str().unwrap() }
fn un(h: &str) -> Vec<u8> { (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect() }
fn at(ms: u64) -> Now { Now { wall_ms: 1_767_225_600_000 + ms, mono_us: ms * 1000 } }
fn rng() -> impl FnMut(&mut [u8]) { |b: &mut [u8]| os_random(b) }

#[test]
fn known_answers() {
    let d = kat();
    for v in d["tags"].as_array().unwrap() {
        let k = Key::parse(s(v, "key")).unwrap();
        let t = v["t"].as_u64().unwrap();
        assert_eq!(k.text(), s(v, "key"));
        assert_eq!(k.fingerprint(), s(v, "fingerprint"));
        assert_eq!(hex(&k.state_key(t)), s(v, "stateKey"));
        assert_eq!(tag(&k, t, s(v, "nonce"), s(v, "domain"), s(v, "aad")).unwrap(), s(v, "tag"));
        assert!(verify_tag(&k, t, s(v, "nonce"), s(v, "tag"), s(v, "domain"), s(v, "aad")) && !verify_tag(&k, t + 1, s(v, "nonce"), s(v, "tag"), s(v, "domain"), s(v, "aad")));
    }
    for v in d["boxes"].as_array().unwrap() {
        let p = decrypt(&Key::parse(s(v, "key")).unwrap(), s(v, "box"), s(v, "aad")).unwrap();
        if let Some(h) = v["plainHex"].as_str() { assert_eq!(hex(&p), h) } else { assert_eq!(p.len(), 65536) }
    }
    for v in d["signed"].as_array().unwrap() {
        assert!(verify(&Key::parse(s(v, "key")).unwrap(), s(v, "data").as_bytes(), s(v, "token"), "data", None, now()));
    }
    for v in d["tokens"].as_array().unwrap() {
        let t = PlanetToken::parse(s(v, "token")).unwrap();
        assert_eq!((t.info().as_str(), t.predict(v["t"].as_u64().unwrap()).as_str()), (s(v, "token"), s(v, "predict")));
    }
    for v in d["frames"].as_array().unwrap() {
        let f = build_frame(&un(s(v, "dirKey")).try_into().unwrap(), &PlanetToken::parse(s(v, "token")).unwrap(),
            v["type"].as_u64().unwrap() as u8, v["seq"].as_u64().unwrap(), v["t"].as_u64().unwrap(), &un(s(v, "dataHex")));
        assert_eq!(hex(&f), s(v, "frame"));
    }
}

#[test]
fn altered_data_is_refused() {
    let (k, mut r) = (Key::generate(now(), &mut rng()), rng());
    let c = encrypt(&k, "비밀".as_bytes(), "a", now(), &mut r);
    assert_eq!(decrypt(&k, &c, "a").unwrap(), "비밀".as_bytes());
    assert!(decrypt(&k, &c, "b").is_err());
    for i in 0..c.len() { for x in ["0", "A", "."] { if &c[i..i + 1] != x {
        assert!(decrypt(&k, &format!("{}{x}{}", &c[..i], &c[i + 1..]), "a").is_err(), "{i}");
    } } }
    for bad in ["", "osfk_", &k.text()[..58], &(k.text() + "A")] { assert!(Key::parse(bad).is_err()) }
}

fn pair(k: &Key, opt: LinkOptions, delay: u64) -> Result<(Channel, Channel, u64)> {
    let mut r = rng();
    let (mut b, mut a) = (Link::connect(k, "b", "기지\"\\", opt)?, Link::accept(k, "기지\"\\", "b", opt)?);
    let (mut t, mut m, mut to_a) = (0, Some(b.hello(at(0), &mut r)?), true);
    while let Some(x) = m {
        t += delay;
        m = if to_a { &mut a } else { &mut b }.step(&x, at(t), &mut r)?;
        to_a = !to_a;
    }
    Ok((b.into_channel().unwrap(), a.into_channel().unwrap(), t))
}

#[test]
fn channel_window_loss_replay_expiry() {
    let k = Key::generate(now(), &mut rng());
    let (mut b, mut a, t) = pair(&k, LinkOptions { delta_ms: 100, active_ms: 10_000, max_rtt_us: Some(20_000) }, 5).unwrap();
    assert_eq!(a.session(), b.session());
    assert!(a.time(at(t)).abs_diff(b.time(at(t))) <= 5);
    let f: Vec<_> = (0..5000u32).map(|i| b.seal(7, &i.to_be_bytes(), at(t)).unwrap()).collect();
    for i in (0..5000).filter(|i| i % 3 != 0) { assert_eq!(a.open(&f[i], at(t)).unwrap(), (7, (i as u32).to_be_bytes().to_vec())) }
    assert_eq!(a.open(&f[4999], at(t)), Err(Error::Replay));
    assert_eq!(a.open(&f[4998], at(t)).unwrap().0, 7);           // late but new
    assert_eq!(a.open(&f[4998], at(t)), Err(Error::Replay));
    assert_eq!(a.open(&f[3000], at(t)), Err(Error::Replay));     // outside the window
    assert_eq!(b.open(&f[0], at(t)), Err(Error::Forged));        // reflected
    let g = b.seal(0, b"", at(t)).unwrap();
    assert_eq!(a.open(&g, at(t + 200)), Err(Error::Stale));
    assert_eq!(b.seal(0, b"", at(20_000)), Err(Error::Expired));
    assert_eq!(pair(&k, LinkOptions { max_rtt_us: Some(20_000), ..Default::default() }, 15).err(), Some(Error::Relay));
}

#[test]
fn every_handshake_bit_flip_is_refused() {
    let k = Key::generate(now(), &mut rng());
    for target in 0..6 { for pos in 0..40 {
        let mut r = rng();
        let o = LinkOptions::default();
        let (mut b, mut a) = (Link::connect(&k, "b", "a", o).unwrap(), Link::accept(&k, "a", "b", o).unwrap());
        let (mut m, mut n, mut refused) = (Some(b.hello(at(0), &mut r).unwrap()), 0, false);
        while let Some(mut x) = m {
            if n == target { let i = x.len() * pos / 40; x[i] ^= 1 }
            match if n % 2 == 0 { &mut a } else { &mut b }.step(&x, at(1), &mut r) { Ok(y) => m = y, Err(_) => { refused = true; break } }
            n += 1;
        }
        assert!(refused, "message {target} position {pos}");
    } }
}

// ---- meetings ----
type Pair = (Meeting, Meeting);
/// Pass messages until nothing is left to send. `t` in ms; `alter` changes one byte of that message (from 1).
fn run(b: &mut Meeting, a: &mut Meeting, t: u64, alter: usize) -> Result<Vec<Vec<u8>>> {
    let (mut r, mut log) = (rng(), vec![]);
    let mut m = Some(b.start(at(t), &mut r)?);
    while let Some(mut x) = m {
        log.push(x.clone());
        if log.len() == alter { let i = x.len() - 12; x[i] ^= 1 }
        m = if log.len() % 2 == 1 { &mut *a } else { &mut *b }.step(&x, at(t), &mut r)?;
    }
    Ok(log)
}
fn make(k: &Key, act: &str, data: &[u8], o: MeetingOptions) -> Pair {
    (Meeting::request(k, "이순신", "정문", act, data, o).unwrap(), Meeting::accept(k, "정문", "이순신", &["열기", "닫기"], o).unwrap())
}
fn meet(k: &Key, act: &str, data: &[u8], o: MeetingOptions) -> Pair { let (mut b, mut a) = make(k, act, data, o); run(&mut b, &mut a, 0, 0).unwrap(); (b, a) }
fn gone(m: &mut Meeting) {
    assert!(!m.alive(at(0)));
    assert_eq!((m.say(b"", at(0)).err(), m.hear(b"", at(0)).err(), m.finish(b"", at(0)).err()), (Some(Error::Dead), Some(Error::Dead), Some(Error::Dead)));
    assert_eq!((m.start(at(0), &mut rng()).err(), m.step(b"", at(0), &mut rng()).err()), (Some(Error::Dead), Some(Error::Dead)));
}

#[test]
fn every_act_has_its_own_two_planets() {
    let (k, o) = (Key::generate(now(), &mut rng()), MeetingOptions::default());
    let mut ms: Vec<Pair> = (0..3).map(|_| meet(&k, "열기", b"1", o)).collect();
    let mut all: Vec<String> = ms.iter().flat_map(|(b, a)| { assert_eq!(b.planets(), a.planets()); b.planets().unwrap().clone() }).collect();
    all.sort(); all.dedup();
    assert_eq!(all.len(), 6);
    let f = ms[0].0.say(b"x", at(1)).unwrap();
    for i in 1..3 { assert_eq!(ms[i].1.hear(&f, at(1)), Err(Error::Forged)); assert!(ms[i].1.alive(at(1))) }   // does not end another act
    assert_eq!(ms[0].1.hear(&f, at(1)).unwrap(), b"x");
    assert_eq!(ms[0].1.hear(&f, at(1)), Err(Error::Replay));
}

#[test]
fn one_use() {
    let k = Key::generate(now(), &mut rng());
    let (mut b, mut a) = meet(&k, "닫기", "문 1".as_bytes(), MeetingOptions::default());
    assert!(a.ready() && b.ready());
    assert_eq!((a.act(), a.data()), ("닫기", "문 1".as_bytes()));
    assert_eq!(b.step(b"", at(0), &mut rng()), Err(Error::Usage));
    assert!(b.alive(at(0)));
    let (spare, last) = (b.say(b"again", at(1)).unwrap(), a.finish(b"done", at(1)).unwrap());
    assert_eq!(a.hear(&spare, at(1)), Err(Error::Dead));
    gone(&mut a);
    assert_eq!(b.hear(&last, at(1)).unwrap(), b"done");
    gone(&mut b);
    b.end();
}

#[test]
fn meeting_times() {
    let (k, o) = (Key::generate(now(), &mut rng()), MeetingOptions::default());
    let (mut b, mut a) = meet(&k, "열기", b"", o);
    for min in 1..=30 {                                      // half an hour with the same two planets
        let t = min * 59_000;
        let f = b.say(b"b", at(t)).unwrap(); assert_eq!(a.hear(&f, at(t)).unwrap(), b"b");
        let g = a.say(b"a", at(t)).unwrap(); assert_eq!(b.hear(&g, at(t)).unwrap(), b"a");
        assert_eq!(a.hear(&f, at(t + 3000)), Err(Error::Stale));
    }
    let end = 30 * 59_000;
    let bad = { let mut f = b.say(b"", at(end + 59_000)).unwrap(); f[20] ^= 1; f };
    assert_eq!(a.hear(&bad, at(end + 59_000)), Err(Error::Forged));     // a forged message does not count as a sign of life
    assert!(a.alive(at(end + 60_000)) && !a.alive(at(end + 60_001)));
    gone(&mut a);
    let long = MeetingOptions { link: LinkOptions { active_ms: 300_000, ..Default::default() }, idle_ms: None };
    let (mut b, _) = meet(&k, "열기", b"", long);
    assert!(b.alive(at(299_990)) && !b.alive(at(300_010)));
    gone(&mut b);
    let short = MeetingOptions { link: LinkOptions { active_ms: 50, ..Default::default() }, idle_ms: None };
    let (mut b, mut a, mut r) = { let (b, a) = make(&k, "열기", b"", short); (b, a, rng()) };      // over before the act is sent
    let mut m = b.start(at(0), &mut r).unwrap();
    for i in 1..=5 { m = if i % 2 == 1 { &mut a } else { &mut b }.step(&m, at(i), &mut r).unwrap().unwrap() }
    assert_eq!(b.step(&m, at(500), &mut r), Err(Error::Expired));
    assert!(!b.ready());
    gone(&mut b);
    let (mut b, mut a) = make(&k, "열기", b"", o);                       // the act itself comes too late
    let mut r = rng();
    let (mut m, mut n) = (b.start(at(0), &mut r).unwrap(), 0);
    while !b.ready() { n += 1; m = if n % 2 == 1 { &mut a } else { &mut b }.step(&m, at(0), &mut r).unwrap().unwrap() }
    assert_eq!(a.step(&m, at(60_001), &mut r), Err(Error::Dead));
    gone(&mut a);
}

#[test]
fn meeting_with_the_wrong_partner_or_act() {
    let (k, o) = (Key::generate(now(), &mut rng()), MeetingOptions::default());
    let door = || Meeting::accept(&k, "정문", "이순신", &["열기"], o).unwrap();
    let ask = |k: &Key, me: &str, peer: &str, act: &str| Meeting::request(k, me, peer, act, b"", o).unwrap();
    for (mut b, e) in [(ask(&k, "이순신", "정문", "닫기"), Error::NotAllowed), (ask(&k, "이순신", "후문", "열기"), Error::Identity),
        (ask(&k, "김좌진", "정문", "열기"), Error::Identity), (ask(&Key::generate(now(), &mut rng()), "이순신", "정문", "열기"), Error::Forged)] {
        let mut a = door();
        assert_eq!(run(&mut b, &mut a, 0, 0), Err(e));
        assert!(!a.ready());
        gone(&mut a);
    }
    for alter in 1..=7 {
        let (mut b, mut a) = (ask(&k, "이순신", "정문", "열기"), door());
        assert!(run(&mut b, &mut a, 0, alter).is_err() && !a.ready(), "message {alter}");
        if alter == 7 { assert!(a.alive(at(0))) }             // as after any forged frame: the genuine message 7 would still be accepted
    }
    let (mut b, mut a) = (ask(&k, "이순신", "정문", "열기"), door());        // a recorded meeting
    let log = run(&mut b, &mut a, 0, 0).unwrap();
    let (mut a, mut r) = (door(), rng());
    assert!(a.step(&log[0], at(0), &mut r).is_ok());
    assert!(a.step(&log[2], at(0), &mut r).is_err());
    gone(&mut a);
    for act in ["", &"가".repeat(22)] { assert_eq!(Meeting::request(&k, "a", "b", act, b"", o).err(), Some(Error::Usage)) }
    let mut b = ask(&k, "이순신", "정문", "열기");
    assert_eq!((b.say(b"", at(0)).err(), b.step(b"{}", at(0), &mut r).err()), (Some(Error::Usage), Some(Error::Usage)));
    assert_eq!(door().start(at(0), &mut r).err(), Some(Error::Usage));
    assert!(b.start(at(0), &mut r).is_ok());                              // wrong use does not end it
}

#[test]
fn peer_with_the_key_that_does_not_follow_the_format() {
    let (k, o) = (Key::generate(now(), &mut rng()), MeetingOptions::default());
    for (kind, first) in [(1, &b""[..]), (1, b"\0"), (1, b"\x05ab"), (1, b"\x01\xff"), (0, b"\x06\xec\x97\xb4\xea\xb8\xb0"), (2, b"x"), (1, &[65; 80])] {
        let (mut b, mut a, mut r) = (Link::connect(&k, "이순신", "정문", o.link).unwrap(), Meeting::accept(&k, "정문", "이순신", &["열기"], o).unwrap(), rng());
        let mut m = b.hello(at(0), &mut r).unwrap();
        while let Some(x) = { let y = a.step(&m, at(0), &mut r).unwrap().unwrap(); b.step(&y, at(0), &mut r).unwrap() } { m = x }
        let f = b.channel().unwrap().seal(kind, first, at(0)).unwrap();
        assert_eq!(a.step(&f, at(0), &mut r), Err(Error::Malformed), "{first:?}");
        gone(&mut a);
    }
}

fn visit(p: &StoragePlanet, k: &Key, vk: &Key, file: &[u8], who: &str, t: u64) -> Result<(Visitor, Meeting, Meeting)> {
    let v = Visitor::open(file, file.len() as u64)?;
    let (mut b, mut a) = (v.meeting(vk, who, "이순신", MeetingOptions::default())?, p.meeting(k, "이순신", MeetingOptions::default())?);
    run(&mut b, &mut a, t, 0)?;
    Ok((v, b, a))
}
fn read(p: &mut StoragePlanet, (v, b, a): &mut (Visitor, Meeting, Meeting), i: u64, file: &[u8], t: u64) -> Result<Vec<u8>> {
    let ask = v.ask(b, i, at(t))?;
    let reply = p.answer(a, &ask, at(t))?;
    let (from, len) = v.place(i);
    v.read(b, i, &reply, &file[from as usize..][..len], at(t))
}
fn random(n: usize) -> Vec<u8> { let mut d = vec![0; n]; os_random(&mut d); d }

#[test]
fn stored_data() {
    let k = Key::generate(at(0), &mut rng());
    for size in [0, 1, PIECE - 1, PIECE, PIECE + 1, 2 * PIECE, 2 * PIECE + 1234] {
        let data = random(size);
        let mut p = StoragePlanet::new(size as u64, 3600_000, "ET", at(0), &mut rng()).unwrap();
        let file = p.pack(&data, at(0)).unwrap();
        let mut w = visit(&p, &k, &k, &file, "ET", 0).unwrap();
        assert_eq!((w.0.pieces(), w.0.id()), (size.div_ceil(PIECE).max(1) as u64, p.id()));
        let all: Vec<u8> = (0..w.0.pieces()).flat_map(|i| read(&mut p, &mut w, i, &file, 10).unwrap()).collect();
        assert!(all == data, "{size}");
        let n = w.0.pieces();
        assert_eq!((read(&mut p, &mut w, n, &file, 10), w.0.place(u64::MAX)), (Err(Error::Usage), (file.len() as u64, 0)));
    }
}

#[test]
fn stored_data_is_only_for_the_recipient() {
    let k = Key::generate(at(0), &mut rng());
    let (mut p, other) = (StoragePlanet::new(3, 3600_000, "ET", at(0), &mut rng()).unwrap(), StoragePlanet::new(3, 1, "ET", at(0), &mut rng()).unwrap());
    let file = p.pack(b"abc", at(0)).unwrap();
    assert_eq!(visit(&p, &k, &k, &file, "김좌진", 0).err(), Some(Error::Identity));
    assert_eq!(visit(&p, &k, &Key::generate(at(0), &mut rng()), &file, "ET", 0).err(), Some(Error::Forged));
    // The id may be public: another partner of the owner must not get the keys, nor the recipient those of another planet.
    for (who, act, id, len) in [("김좌진", STORAGE_ACT, p.id(), 8), ("ET", "열기", p.id(), 8), ("ET", STORAGE_ACT, other.id(), 8), ("ET", STORAGE_ACT, p.id(), 7), ("ET", STORAGE_ACT, p.id(), 8)].map(|(w, a, i, l)| (w, a, *i, l)) {
        let o = MeetingOptions::default();
        let (mut b, mut a) = (Meeting::request(&k, who, "이순신", act, &id, o).unwrap(), Meeting::accept(&k, "이순신", who, &[act], o).unwrap());
        run(&mut b, &mut a, 0, 0).unwrap();
        let q = b.say(&[0; 8][..len], at(1)).unwrap();
        let good = who == "ET" && act == STORAGE_ACT && id == *p.id() && len == 8;
        match p.answer(&mut a, &q, at(1)) { Ok(r) => assert!(good && b.hear(&r, at(1)).unwrap().len() == 32), Err(e) => assert!(!good && e == Error::Malformed) }
        assert_eq!(a.alive(at(1)), good);
    }
}

#[test]
fn stored_data_ends_with_the_planet() {
    let (k, data, life) = (Key::generate(at(0), &mut rng()), random(PIECE + 9), 60_000);
    let mut p = StoragePlanet::new(data.len() as u64, life, "E\"T\t", at(0), &mut rng()).unwrap();
    assert_eq!(p.save(&k, at(0), &mut rng()), Err(Error::Usage));                       // not loaded yet
    let head = p.head();
    let first = p.pack_piece(&data[..PIECE], false, at(0)).unwrap();
    assert_eq!(p.save(&k, at(0), &mut rng()), Err(Error::Usage));                       // only in part
    for bad in [(&data[..5], false), (&data[..10], true), (&data[..0], true)] { assert_eq!(p.pack_piece(bad.0, bad.1, at(0)), Err(Error::Usage)) }
    let file = [&head[..], &first, &p.pack_piece(&data[PIECE..], true, at(0)).unwrap()].concat();
    assert_eq!((p.pack_piece(b"", true, at(0)), p.pack(b"", at(0))), (Err(Error::Usage), Err(Error::Usage)));
    let text = p.save(&k, at(0), &mut rng()).unwrap();
    let mut q = StoragePlanet::load(&k, &text, at(life - 1)).unwrap();
    assert_eq!((q.size(), q.recipient(), q.ends_ms(), q.id()), (p.size(), "E\"T\t", p.ends_ms(), p.id()));
    assert_eq!(q.pack(b"", at(0)), Err(Error::Usage));
    let mut w = visit(&q, &k, &k, &file, "E\"T\t", life - 100).unwrap();
    assert!(read(&mut q, &mut w, 0, &file, life - 100).unwrap() == data[..PIECE]);

    let mut p = StoragePlanet::new(data.len() as u64, life, "ET", at(0), &mut rng()).unwrap();
    let file = p.pack(&data, at(0)).unwrap();
    let text = p.save(&k, at(0), &mut rng()).unwrap();
    let mut q = StoragePlanet::load(&k, &text, at(1)).unwrap();
    let mut w = visit(&q, &k, &k, &file, "ET", life - 100).unwrap();
    assert!(read(&mut q, &mut w, 1, &file, life - 1).unwrap() == data[PIECE..]);
    assert_eq!(read(&mut q, &mut w, 1, &file, life), Err(Error::Dead));
    assert!(!w.1.alive(at(life)) && !w.2.alive(at(life)) && !q.alive(at(0)));            // turning the clock back does not help
    assert_eq!(StoragePlanet::load(&k, &text, at(life)).err(), Some(Error::Dead));
    assert_eq!(StoragePlanet::load(&Key::generate(at(0), &mut rng()), &text, at(0)).err(), Some(Error::Forged));
    let back = Now { wall_ms: at(1).wall_ms, mono_us: at(life).mono_us };                // the clock was set back while nobody asked
    assert!(!StoragePlanet::load(&k, &text, at(1)).unwrap().alive(back) && !StoragePlanet::new(1, life, "ET", at(0), &mut rng()).unwrap().alive(back));
    for bad in ["", "[]", "{}", "[1,1,\"ET\",1,\"00\",\"00\",true]", "[1,1,2,3,4,5,6]", "[1,1,\"ET"] {
        assert_eq!(StoragePlanet::load(&k, &encrypt(&k, bad.as_bytes(), "storage-planet", at(0), &mut rng()), at(0)).err(), Some(Error::Malformed), "{bad}");
    }
    p.end();
    assert_eq!((p.alive(at(0)), p.save(&k, at(0), &mut rng())), (false, Err(Error::Dead)));
    for (size, life, to) in [(1, 0, "ET"), (1, 1, ""), (1, 1, "a|b"), (1, 1, "a\nb"), (u64::MAX, 1, "ET"), (1, u64::MAX, "ET")] { assert_eq!(StoragePlanet::new(size, life, to, at(0), &mut rng()).err(), Some(Error::Usage)) }
    assert!((StoragePlanet::new(100_000_000_000_000, 1, "ET", at(0), &mut rng()).unwrap().radius() - 28794.1).abs() < 0.1);
}

#[test]
fn damaged_stored_data() {
    let (k, data) = (Key::generate(at(0), &mut rng()), random(2 * PIECE + 5));
    let mut p = StoragePlanet::new(data.len() as u64, 3600_000, "ET", at(0), &mut rng()).unwrap();
    let (file, s) = (p.pack(&data, at(0)).unwrap(), PIECE + 16);
    let mut altered = file.clone();
    altered[100] ^= 1;
    let swapped = [&file[..24], &file[24 + s..24 + 2 * s], &file[24..24 + s], &file[24 + 2 * s..]].concat();
    let longer = [&file[..], &[0]].concat();
    for (bad, i) in [(&altered[..], 0), (&swapped, 0), (&file[..24 + 2 * s], 1), (&file[..file.len() - 1], 2), (&longer, 2), (&file[..24], 0)] {
        let mut w = visit(&p, &k, &k, bad, "ET", 0).unwrap();
        assert_eq!(read(&mut p, &mut w, i, bad, 1), Err(Error::Forged));
    }
    for bad in [&b""[..], &file[..23], &[0; 100]] { assert_eq!(Visitor::open(bad, bad.len() as u64).err(), Some(Error::Malformed)) }
}

#[test]
fn files() {
    let k = Key::generate(at(0), &mut rng());
    let seal = |data: &[u8]| {
        let mut f = FileCipher::encrypt(&k, at(0), &mut rng());
        let (mut out, n) = (f.head().to_vec(), data.len().div_ceil(FILE_CHUNK).max(1));
        for i in 0..n { out.extend(f.chunk(&data[i * FILE_CHUNK..data.len().min((i + 1) * FILE_CHUNK)], i == n - 1).unwrap()) }
        assert_eq!(f.chunk(b"", true), Err(Error::Usage));
        out
    };
    let open = |k: &Key, file: &[u8]| -> Result<Vec<u8>> {
        let (mut f, b) = (FileCipher::decrypt(k, &file[..file.len().min(FILE_HEAD)])?, &file[FILE_HEAD..]);
        let (mut out, n) = (Vec::new(), b.len().div_ceil(FILE_CHUNK + 16).max(1));
        for i in 0..n {
            let r = f.chunk(&b[i * (FILE_CHUNK + 16)..b.len().min((i + 1) * (FILE_CHUNK + 16))], i == n - 1);
            if r.is_err() { assert_eq!(f.chunk(&b[..16.min(b.len())], true), Err(Error::Usage)) }
            out.extend(r?);
        }
        Ok(out)
    };
    for n in [0, 1, FILE_CHUNK - 1, FILE_CHUNK, FILE_CHUNK + 1, 3 * FILE_CHUNK] {
        let data = random(n);
        let file = seal(&data);
        assert!(open(&k, &file).unwrap() == data, "{n}");
        let mut flip = file.clone();
        *flip.last_mut().unwrap() ^= 1;
        for bad in [&flip[..], &file[..file.len() - 1], &[&file[..], &[0]].concat(), &file[..32]] { assert_eq!(open(&k, bad).err(), Some(Error::Forged), "{n}") }
        if n > FILE_CHUNK { assert_eq!(open(&k, &file[..32 + FILE_CHUNK + 16]).err(), Some(Error::Forged)) }
        assert_eq!(open(&Key::generate(at(0), &mut rng()), &file).err(), Some(Error::Forged));
        for bad in [&b""[..], &file[..31], &[0; 32], &[&b"OSFFILE\n"[..], &[255; 24]].concat()] { assert_eq!(open(&k, bad).err(), Some(Error::Malformed)) }
    }
    let mut f = FileCipher::encrypt(&k, at(0), &mut rng());
    assert_eq!((f.chunk(b"short", false), f.chunk(&random(FILE_CHUNK + 1), true)), (Err(Error::Usage), Err(Error::Usage)));
    f.chunk(&random(FILE_CHUNK), false).unwrap();
    assert_eq!(f.chunk(b"", true), Err(Error::Usage));
}
