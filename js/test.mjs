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
const tv = new osf.TxVerifier(), tx = await osf.signTx(uk, { to: '김좌진', amount: 5 })
ok(await tv.accept(uk, { amount: 5, to: '김좌진' }, tx) && !await tv.accept(uk, { amount: 5, to: '김좌진' }, tx), 'tx once')

const B = osf.Link.connect(k, 'b', 'a'), A = osf.Link.accept(k, 'a', 'b')
for (let m = await B.hello(), s = A; m; s = s === A ? B : A) m = await s.step(m)
const fr = []; for (let i = 0; i < 500; i++) fr.push(await A.channel.seal('m' + i))
let good = true; for (let i = 0; i < 500; i++) if (i % 4) good &&= new TextDecoder().decode(await B.channel.open(fr[i])) === 'm' + i
ok(good, 'frames with loss')
const twice = await Promise.allSettled([B.channel.open(fr[0]), B.channel.open(fr[0])])
ok(twice.filter(x => x.status === 'fulfilled').length === 1, 'concurrent replay')
ok(await refused(async () => A.channel.open(await A.channel.seal('x'))), 'reflection')
console.log(`${n} checks, ${fail} failed`)
process.exit(fail ? 1 : 0)
