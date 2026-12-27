// node js/test.mjs — known answers from the Python reference plus behaviour tests.
import { readFileSync } from 'node:fs'
import * as osf from './osf.js'
const kat = JSON.parse(readFileSync(new URL('../kat/vectors.json', import.meta.url)))
let n = 0, fail = 0
const ok = (c, w) => { n++; if (!c) { fail++; console.log('FAIL', w) } }
const refused = async f => { try { await f(); return false } catch (e) { if (e instanceof osf.OsfError) return true; throw e } }
const h16 = x => x.toString(16).padStart(16, '0'), sha = async b => osf.toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', b)))
for (const [i, v] of kat.tags.entries()) {
  const k = await osf.Key.parse(v.key), p = await k.planet()
  ok(await k.fingerprint() === v.fingerprint && [p.lon, p.lat, p.az, p.wh, p.wv].map(h16).join() === v.planet.join(), `planet ${i}`)
  ok(await k.state(v.t) === v.state && osf.toHex(await k.stateKey(v.t)) === v.stateKey, `state ${i}`)
  ok(await osf.tag(k, v.t, v.nonce, v.domain, v.aad) === v.tag, `tag ${i}`)
}
for (const [i, v] of kat.boxes.entries()) ok(await sha(await osf.decrypt(v.key, v.box, v.aad)) === v.plainSha256, `box ${i}`)
for (const [i, v] of kat.signed.entries()) ok(await osf.verify(v.key, v.data, v.token), `signed ${i}`)
for (const [i, v] of kat.tokens.entries()) { const t = await osf.PlanetToken.parse(v.token); ok(t.info() === v.token && await t.predict(v.t) === v.predict, `token ${i}`) }
for (const [i, v] of kat.frames.entries()) {
  const f = await osf.Channel.frame(osf.fromHex(v.dirKey), await osf.PlanetToken.parse(v.token), v.type, v.seq, v.t, osf.fromHex(v.dataHex))
  ok(osf.toHex(f) === v.frame, `frame ${i}`)
}
for (const [i, v] of kat.tx.entries()) ok(osf.canonicalTx(v.tx) === v.canonical, `tx ${i}`)

const k = osf.newKey(), c = await osf.encrypt(k, '비밀 🌍', 'a')
ok(await osf.decryptText(k, c, 'a') === '비밀 🌍' && await refused(() => osf.decrypt(k, c)) && await refused(() => osf.decrypt(osf.newKey(), c, 'a')), 'encrypt')
for (let i = 0; i < c.length; i++) for (const r of '0A.') if (c[i] !== r) ok(await refused(() => osf.decrypt(k, c.slice(0, i) + r + c.slice(i + 1), 'a')), `altered ${i}`)
const lk = await osf.lockKey(k, 'pw')
ok(await osf.unlockKey(lk, 'pw') === k && await refused(() => osf.unlockKey(lk, 'pW')), 'password')
for (const bad of ['', null, 5, k.slice(0, -1), k + 'A']) ok(await refused(() => osf.Key.parse(bad)), 'bad key')

const srv = new osf.LoginServer(osf.newKey()), uk = await srv.enroll('이순신'), cl = new osf.LoginClient('이순신', uk)
let h = cl.start(); const a = await cl.answer(await srv.challenge(h.user, h.nonce))
const [r1, r2] = await Promise.all([srv.login(a), srv.login(a)])
ok((r1 === null) !== (r2 === null) && await srv.whoami(r1 ?? r2) === '이순신', 'login once')
ok(await refused(() => srv.enroll('이순신')), 'takeover')
h = cl.start(); ok(await refused(async () => cl.answer(await new osf.LoginServer(osf.newKey()).challenge(h.user, h.nonce))), 'fake server')
// ---- files ----
for (const n of [0, 1, 65535, 65536, 65537, 196608, 17 * 2 ** 20 + 1]) {
  const data = new Uint8Array(n).map((_, i) => i * 31 >> 3), file = await osf.encryptFile(k, new Blob([data])), back = new Uint8Array(await (await osf.decryptFile(k, file)).arrayBuffer())
  ok(back.length === n && back.every((x, i) => x === data[i]) && file.size === 32 + n + 16 * Math.max(1, Math.ceil(n / 65536)), 'file ' + n)
  const b = new Uint8Array(await file.arrayBuffer()), flip = b.slice(); flip[b.length - 1] ^= 1
  for (const bad of [flip, b.slice(0, -1), new Uint8Array([...b.slice(0, 40), 0]), b.slice(0, 32), b.slice(0, 31), new Uint8Array(0), ...n > 65536 ? [b.slice(0, 32 + 65552)] : []])
    ok(await refused(() => osf.decryptFile(k, new Blob([bad]))), 'damaged file ' + n)
  ok(await refused(() => osf.decryptFile(osf.newKey(), file)), 'file with another key')
}

{
  const data = new Uint8Array([1, 2, 3]), back = await osf.decryptFile(k, new Uint8Array(await (await osf.encryptFile(k, data)).arrayBuffer()))
  ok(back.size === 3, 'bytes instead of a Blob')
  for (const bad of [undefined, null, 5, {}, { size: 3 }, 'a.pdf']) { let e = null; try { await osf.encryptFile(k, bad) } catch (x) { e = x } ok(e instanceof TypeError, 'not a file: ' + bad) }
  const short = new Blob([data]); Object.defineProperty(short, 'size', { value: 9 })
  ok(await osf.encryptFile(k, short).then(() => false, e => e instanceof osf.OsfError), 'the file became shorter')
}

// a site that forwards every message between the user and the real server
const bank = new osf.LoginServer(osf.newKey(), undefined, { site: 'https://bank.example' }), bk = await bank.enroll('이순신')
const via = async (site, opt = { site }) => { const c = new osf.LoginClient('이순신', bk, opt), m = c.start(); return bank.login(await c.answer(await bank.challenge(m.user, m.nonce))) }
ok(await via('https://bank.example') !== null, 'login bound to its site')
for (const s of ['https://evil.example', 'http://bank.example', '', undefined]) ok(await refused(() => via(s)), 'relayed login')
const real = globalThis.fetch; globalThis.fetch = async (u, o) => { const b = JSON.parse(o.body); return Response.json(u.endsWith('/c') ? await bank.challenge(b.user, b.nonce) : { s: await bank.login(b) }) }
ok((await new osf.LoginClient('이순신', bk).login('https://BANK.example:443/c', 'https://bank.example/l')).s, 'login() takes the origin of its URL')
ok(await refused(() => new osf.LoginClient('이순신', bk).login('https://evil.example/c', 'https://evil.example/l')), 'relay over HTTP'); globalThis.fetch = real
for (const j of [null, 5, {}, { id: 1, time: 1 }, { id: 'q', time: 1, tag: [] }]) ok(await srv.login(j) === null, 'junk')
ok(await srv.logoutEverywhere('이순신') === 1 && await srv.whoami(r1 ?? r2) === null, 'logout')
{ // new key in one step; a login with the old key that is under way at that moment must not leave a session
  const st = new osf.MemoryStore(), s = new osf.LoginServer(osf.newKey(), st), k1 = await s.enroll('이순신')
  const go = async k => { const c = new osf.LoginClient('이순신', k), m = c.start(); return s.login(await c.answer(await s.challenge(m.user, m.nonce))) }
  const t1 = await go(k1), k2 = await s.replaceKey('이순신'), t2 = await go(k2)
  ok(await s.whoami(t1) === null && await s.whoami(t2) === '이순신' && await refused(() => go(k1)), 'replaceKey')
  let unknown = false; try { await s.replaceKey('김좌진') } catch { unknown = true } ok(unknown && !await s.isEnrolled('김좌진'), 'replaceKey needs a user')
  const put = st.put.bind(st); let id = null
  st.put = async (kind, i, ...r) => { if (kind === 'sess') { await s.replaceKey('이순신'); id = i } return put(kind, i, ...r) }
  ok(await go(k2) === null && id && await st.get('sess', id) === null, 'key replaced during a login')
}
{ // login with two planets made for it
  const st = new osf.MemoryStore(), site = 'https://bank.example', s = new osf.LoginServer(osf.newKey(), st, { site }), k1 = await s.enroll('이순신')
  const go = async (k = k1, { user = '이순신', at = site, act = 'login', acts } = {}) => {
    const b = osf.Meeting.request(k, user, at, act), a = await s.meet(user, acts)
    for (let m = await b.start(), turn = a; m; turn = turn === a ? b : a) m = await turn.step(m)
    const t = await s.session(a); await b.hear(await a.finish()); ok(!a.alive && !b.alive, 'gone after the login'); return [t, a]
  }
  const [t, m1] = await go(); ok(await s.whoami(t) === '이순신' && await s.session(m1) === null, 'login by meeting')
  for (const f of [() => go(osf.newKey()), () => go(k1, { user: '김좌진' }), () => go(k1, { at: 'https://evil.example' }), () => go(k1, { act: 'transfer' }), () => s.meet('a|b'), () => s.meet(null), () => s.meet(site)]) ok(await refused(f), 'login by meeting refused')
  ok((await go(k1, { act: 'transfer', acts: ['transfer'] }))[0] === null, 'a transfer opens no session')
  const put = st.put.bind(st); st.put = async (kind, i, ...r) => { if (kind === 'sess') await s.replaceKey('이순신'); return put(kind, i, ...r) }
  ok((await go())[0] === null && await refused(() => go()), 'key replaced during a login by meeting')
  for (const u of ['', 'a|b', 'a\nb', 'x'.repeat(129), site, null]) { let e; try { await s.enroll(u) } catch (x) { e = x } ok(e instanceof TypeError, 'a name that could not log in') }
  let need = false; try { await new osf.LoginServer(osf.newKey()).meet('x') } catch { need = true } ok(need, 'needs its site')
}
const tv = new osf.TxVerifier(), tx = await osf.signTx(uk, { to: '김좌진', amount: 5 })
ok(await tv.accept(uk, { amount: 5, to: '김좌진' }, tx) && !await tv.accept(uk, { amount: 5, to: '김좌진' }, tx), 'tx once')
const typeError = async f => { try { await f(); return false } catch (e) { return e instanceof TypeError } }
let deep = []; for (let i = 0; i < 1e5; i++) deep = [deep]
for (const bad of [{ at: new Date() }, { m: new Map([[1, 2]]) }, { x: new (class { #a = 1 })() }, { x: '\ud800' }, { '\ud800': 1 }, { x: [, 1] }, { x: 1.5 }, { x: undefined }, Math, new (class extends null { constructor() { return Object.create(new.target.prototype) } })(), Object.create(Object.assign(Object.create(null), { amount: 5 })), { [Symbol('amount')]: 5 }, Object.defineProperty({}, 'amount', { value: 5 }), Object.assign([1], { amount: 5 })]) ok(await typeError(() => osf.signTx(uk, bad)), 'not a transaction')
for (const bad of [{ at: new Date() }, { x: 1.5 }, { x: deep }, undefined]) ok(await tv.accept(uk, bad, tx) === false, 'not accepted')
ok(osf.canonicalTx(Object.assign(Object.create(null), { a: 1 })) === '{"a":1}', 'object without a prototype')
{ const s = new osf.MemoryStore(), t = new osf.TxVerifier(s); await s.put('tx', 'old', '1', -1); let n = 0; const p = s.purge.bind(s); s.purge = async () => { n++; return p() }; for (let i = 0; i < 3; i++) ok(await t.accept(uk, { i }, await osf.signTx(uk, { i })), 'accepted'); ok(n === 1, 'old transactions are removed') }
for (const f of [() => new osf.TxVerifier(undefined, null), () => new osf.TxVerifier(undefined, 2 ** 60), () => new osf.TxVerifier(undefined, NaN), () => new osf.LoginServer(uk, undefined, { sessionTtlMs: '1000' }), () => new osf.LoginServer(uk, undefined, { deltaMs: NaN }),
  () => osf.Link.connect(uk, 'a', 'b', { activeMs: '1' }), () => osf.Link.connect(uk, 'a', 'b', { deltaMs: NaN }), () => osf.Meeting.request(uk, 'a', 'b', 'x', '', { idleMs: '1' }), () => osf.verify(uk, 'x', 'y', { maxAgeMs: NaN })]) ok(await typeError(f), 'a time that is no number')

const slow = { deltaMs: 60_000 }, B = osf.Link.connect(k, 'b', 'a', slow), A = osf.Link.accept(k, 'a', 'b', slow)      // also passes on a busy computer
for (let m = await B.hello(), s = A; m; s = s === A ? B : A) m = await s.step(m)
const fr = []; for (let i = 0; i < 500; i++) fr.push(await A.channel.seal('m' + i))
let good = true; for (let i = 0; i < 500; i++) if (i % 4) good &&= new TextDecoder().decode(await B.channel.open(fr[i])) === 'm' + i
ok(good, 'frames with loss')
const twice = await Promise.allSettled([B.channel.open(fr[0]), B.channel.open(fr[0])])
ok(twice.filter(x => x.status === 'fulfilled').length === 1, 'concurrent replay')
ok(await refused(async () => A.channel.open(await A.channel.seal('x'))), 'reflection')
// ---- meetings: two planets for one act ----
const txt = b => new TextDecoder().decode(b)
const run = async (b, a, log = []) => { for (let m = await b.start(), s = a; m; s = s === a ? b : a) { log.push(m); m = await s.step(m) } return [b, a, log] }
const meet = (key, me, peer, act, data = '', opt = {}) => run(osf.Meeting.request(key, me, peer, act, data, opt), osf.Meeting.accept(key, peer, me, [act], opt))
{
  const ms = [await meet(osf.newKey(), '이순신', '김좌진', '대화'), await meet(k, '이순신', '정문', '열기', '1'), await meet(k, '이순신', '정문', '열기', '2')]
  ok(ms.every(([b, a]) => b.planets.join() === a.planets.join() && a.ready && b.ready && a.alive && b.alive) && new Set(ms.flatMap(m => m[0].planets)).size === 6, 'six planets')
  ok(ms[1][1].act === '열기' && txt(ms[1][1].data) === '1', 'act and data')
  const f = await ms[1][0].say('x')
  ok(await refused(() => ms[0][1].hear(f)) && await refused(() => ms[2][1].hear(f)) && ms[0][1].alive && ms[2][1].alive && txt(await ms[1][1].hear(f)) === 'x', 'frame of another meeting')
  const [b, a] = ms[1], spare = await b.say('again'), done = await a.finish('완료')
  ok(!a.alive && b.alive && txt(await b.hear(done)) === '완료' && !b.alive, 'final message')
  for (const [n2, g] of Object.entries({ hearA: () => a.hear(spare), hearB: () => b.hear(done), say: () => b.say('x'), finish: () => a.finish(), step: () => b.step(spare) }))
    ok(await refused(async () => g()), 'gone: ' + n2)
}
{
  const [, , log] = await meet(k, 'b', 'a', 'open'), door = osf.Meeting.accept(k, 'a', 'b', ['open'])
  ok(log.length === 7, 'seven messages')
  await door.step(log[0]); ok(await refused(() => door.step(log[2])) && !door.ready && !door.alive && await refused(() => door.step(log[2])), 'recorded meeting')
  for (let at = 2; at < 6; at++) {                        // one encoding per value: upper case is refused in messages 3 to 6
    const b = osf.Meeting.request(k, 'b', 'a', 'open'), a = osf.Meeting.accept(k, 'a', 'b', ['open']); let m = await b.start(), s = a
    for (let i = 0; i < at; i++) { m = await s.step(m); s = s === a ? b : a }
    const up = new TextEncoder().encode(new TextDecoder().decode(m).toUpperCase())
    ok(await refused(() => s.step(up)) && !s.alive, 'upper case ' + (at + 1))
  }
  for (const [key, me, act] of [[osf.newKey(), 'b', 'open'], [k, 'c', 'open'], [k, 'b', 'admin']]) {
    const a = osf.Meeting.accept(k, 'a', 'b', ['open'])
    ok(await refused(() => run(osf.Meeting.request(key, me, 'a', act), a)) && !a.alive && !a.ready, 'wrong partner or act')
  }
}
{
  const [b, a] = await meet(k, 'b', 'a', 'x', '', { idleMs: 120 }), junk = () => globalThis.crypto.getRandomValues(new Uint8Array(60))
  let all = true; for (let i = 0; i < 200; i++) all &&= await refused(() => a.hear(junk()))
  ok(all && txt(await a.hear(await b.say('still here'))) === 'still here', 'garbage does not end it')
  const late = await b.say('late'); await new Promise(r => setTimeout(r, 160))
  ok(!a.alive && await refused(() => a.hear(late)), 'silent peer')
  const [d, c] = await meet(k, 'b', 'a', 'x', '', { idleMs: null, activeMs: 150 }); ok(c.alive && d.alive, 'before the end of its life')
  await new Promise(r => setTimeout(r, 180)); ok(!c.alive && !d.alive, 'end of its life')
  b.end(); b.end(); ok(!b.alive, 'end twice')
  for (const f of [() => osf.Meeting.request(k, 'b', 'a', ''), () => osf.Meeting.request(k, 'b', 'a', '가'.repeat(22)), () => osf.Meeting.accept(k, 'a', 'b', 'open'), () => osf.Meeting.request(k, 'b', 'a', 'x').say('early')]) { let e; try { f() } catch (x) { e = x } ok(e instanceof TypeError || e instanceof osf.OsfError, 'misuse') }
}
for (let at = 1; at <= 7; at++) {                          // end() while step() is still working on message `at`
  const b = osf.Meeting.request(k, 'b', 'a', 'x'), a = osf.Meeting.accept(k, 'a', 'b', ['x']); let m = await b.start(), s = a
  for (let i = 1; i < at; i++) { m = await s.step(m); s = s === a ? b : a }
  const p = s.step(m); s.end()
  ok(await refused(() => p) && !s.alive && !s.ready && await refused(() => s.say('x')), 'ended during message ' + at)
}
// ---- storage planet ----
{
  const PIECE = 1 << 20, data = new Uint8Array(2 * PIECE + 1234); for (let i = 0; i < data.length; i += 65536) crypto.getRandomValues(data.subarray(i, i + 65536))
  const p = new osf.StoragePlanet(data.length, 3600_000, 'ET'), file = await p.pack(data), same = (x, y) => osf.toHex(x) === osf.toHex(y)
  const visit = async (f = file, who = 'ET', key = k, pl = p) => { const v = await osf.Visitor.open(f), [b, a] = await run(v.meeting(key, who, '이순신'), pl.meeting(k, '이순신')); return async i => v.read(b, i, await pl.answer(a, await v.ask(b, i))) }
  const read = await visit()
  ok(same(await read(0), data.subarray(0, PIECE)) && same(await read(2), data.subarray(2 * PIECE)) && same(await read(1), data.subarray(PIECE, 2 * PIECE)), 'stored data')
  ok(await refused(() => visit(file, 'other')) && await refused(() => visit(file, 'ET', osf.newKey())), 'only the recipient')
  const bad = new Uint8Array(await file.arrayBuffer()); bad[100] ^= 1
  ok(await refused(async () => (await visit(new Blob([bad])))(0)) && await refused(async () => (await visit(file.slice(0, 24 + 2 * (PIECE + 16))))(1)), 'altered or truncated')
  ok(await refused(() => p.pack(data)) && await refused(() => new osf.StoragePlanet(3, 1000, 'ET').pack(new Uint8Array(4))) && await refused(() => osf.Visitor.open(new Blob(['x']))), 'loaded once, size, format')
  for (const who of ['김좌진', 'ET']) {                   // the id may be public: another partner of the owner must not get the keys
    const [b, a] = await meet(k, who, '이순신', 'osf.storage', p.id), v = await osf.Visitor.open(file), q = await v.ask(b, 0)
    ok(who === 'ET' ? same(await v.read(b, 0, await p.answer(a, q)), data.subarray(0, PIECE)) : await refused(() => p.answer(a, q)) && !a.alive, 'asked by ' + who)
  }
  const box = await p.save(k), q = await osf.StoragePlanet.load(k, box); ok(same(await (await visit(file, 'ET', k, q))(2), data.subarray(2 * PIECE)) && q.size === p.size && q.born === p.born, 'saved and loaded')
  ok(await refused(() => q.pack(data)) && await refused(() => osf.StoragePlanet.load(osf.newKey(), box)) && await refused(() => new osf.StoragePlanet(3, 1000, 'ET').save(k)), 'loaded once, another key, saved only when loaded')
  const nowReal = Date.now; Date.now = () => nowReal() + 3600_000; ok(await refused(() => osf.StoragePlanet.load(k, box)), 'loaded after its life'); ok(!p.alive && await refused(() => read(0)), 'gone after its life')
  Date.now = nowReal; ok(!p.alive && await refused(() => read(0)), 'turning the clock back does not help')
  const t = new osf.StoragePlanet(3, 1000, 'ET'), mono = performance.now.bind(performance); performance.now = () => mono() + 1000; ok(!t.alive, 'the clock was set back during its life'); performance.now = mono
  for (const a of [[-1, 1, 'ET'], [1.5, 1, 'ET'], [1, 0.5, 'ET'], [1, Infinity, 'ET'], [1, 1, ''], [1, 1, 'a|b'], [1, 1]]) { let ok2 = false; try { new osf.StoragePlanet(...a) } catch (e) { ok2 = e instanceof TypeError } ok(ok2, 'bad planet ' + a) }
  ok(Math.round(new osf.StoragePlanet(1e14, 1, 'ET').radius) === 28794, 'radius')
  const sp = new osf.Space(100), one = sp.create(60, 60_000, 'ET'); ok(sp.free === 40 && sp.capacity === 100 && await refused(() => sp.create(41, 1000, 'ET')), 'space')
  one.end(); ok(sp.free === 100, 'space given back'); for (const c of [-1, 1.5, '1', undefined]) { let t = false; try { new osf.Space(c) } catch (e) { t = e instanceof TypeError } ok(t, 'bad space ' + c) }
  const e = new osf.StoragePlanet(0, 1000, 'ET'), er = await visit(await e.pack(new Uint8Array(0)), 'ET', k, e); ok((await er(0)).length === 0, 'empty')
}
// ---- removing a user, ending a planet early ----
{
  const S = 'https://example.com', key = osf.newKey(), s = new osf.LoginServer(osf.newKey(), undefined, { site: S }); await s.enroll('안중근', key)
  const login = async () => { const b = osf.Meeting.request(key, '안중근', S, 'login'), a = await s.meet('안중근'); await run(b, a); return s.session(a) }
  const t = await login(), late = osf.Meeting.request(key, '안중근', S, 'login'), a = await s.meet('안중근'); await run(late, a)
  ok(await s.whoami(t) === '안중근', 'logged in'); await s.remove('안중근')
  ok(await s.whoami(t) === null && !await s.isEnrolled('안중근'), 'a removed user has no session')
  ok(await refused(async () => { if (!await s.session(a)) throw new osf.Rejected('no') }), 'nor one from a login begun before')
  ok(await refused(login), 'and cannot log in')
  const p = new osf.StoragePlanet(3, 60_000, 'ET'); await p.pack(new Uint8Array(3)); ok(p.alive, 'alive'); p.end(); ok(!p.alive, 'ended early')
}
{ const e = await osf.decrypt(osf.newKey(), await osf.encrypt(osf.newKey(), 'x')).catch(e => e); ok(e instanceof osf.Rejected && e.reason === e.message && e.reason, 'reason') }
console.log(`${n} checks, ${fail} failed`)
process.exit(fail ? 1 : 0)
