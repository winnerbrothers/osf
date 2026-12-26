// JavaScript side of interop_test.go: reads [operation, arguments...] as one JSON line, answers {"ok": ...} or {"error": name}.
import { createInterface } from 'node:readline'
import * as osf from '../../js/osf.js'

const srv = new osf.LoginServer(osf.newKey(), undefined, { site: 'https://example.com' }), dec = new TextDecoder()
let cl, ln
const OPS = {
  enroll: (u, k) => srv.enroll(u, k), challenge: h => srv.challenge(h.user, h.nonce), login: a => srv.login(a), whoami: t => srv.whoami(t),
  start: (u, k) => { cl = new osf.LoginClient(u, k, { site: 'https://example.com' }); return cl.start() }, answer: c => cl.answer(c),
  link: (role, key, me, peer) => { ln = osf.Link[role](key, me, peer); return 'X25519' },
  hello: async () => osf.toHex(await ln.hello()), step: async m => { const r = await ln.step(osf.fromHex(m)); return r && osf.toHex(r) },
  seal: async s => osf.toHex(await ln.channel.seal(s)), open: async f => dec.decode(await ln.channel.open(osf.fromHex(f))),
  session: () => ln.channel.session, canonical: s => osf.canonicalTx(JSON.parse(s)), sign_tx: (k, s) => osf.signTx(k, JSON.parse(s)),
}
for await (const line of createInterface({ input: process.stdin })) {
  const [op, ...a] = JSON.parse(line)
  let r
  try { r = { ok: await OPS[op](...a) ?? null } } catch (e) { if (!(e instanceof osf.OsfError)) throw e; r = { error: e.message } }
  process.stdout.write(JSON.stringify(r) + '\n')
}
