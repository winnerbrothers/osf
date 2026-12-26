// Working login site: node examples/node/web_login.mjs  ->  http://localhost:8423
import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import * as osf from '../../js/osf.js'                    // in your own project: import * as osf from 'planet-osf'

const PORT = +(process.env.PORT ?? 8423), LIFE = 30_000, MOST = 10_000
const SITE = process.env.OSF_SITE ?? `http://localhost:${PORT}`, SECURE = SITE.startsWith('https:') ? '; Secure' : ''
const FILES = { '/': ['text/html', '../web/login.html'], '/osf.js': ['text/javascript', '../../js/osf.js'] }

// OSF_SITE is the address users type, e.g. https://example.com. It stops a site that relays logins to this server.
// The master key encrypts all user keys. In production set OSF_MASTER_KEY and give LoginServer a store over your database.
const srv = new osf.LoginServer(process.env.OSF_MASTER_KEY ?? osf.newKey(), undefined, { site: SITE })
// A real site also needs a limit on the number of requests per address, and its own check of who may sign up.

const meetings = new Map()                                // number -> { m, end }; one server process keeps them

/** One message of a login; a login takes four calls. `old`: the session this browser had. */
async function meet({ user, id, m: message }, old) {
  for (const [k, v] of meetings) if (Date.now() > v.end) meetings.delete(k)
  if (!id && meetings.size >= MOST) return [503, { error: '잠시 후 다시 시도하세요' }]
  const m = id ? meetings.get(id)?.m : await srv.meet(user)
  meetings.delete(id)                                     // taken out: one call at a time
  if (!m) throw new osf.Rejected('the planets are gone')
  const out = await m.step(osf.fromHex(message))          // throws Rejected without the user's key
  if (out) {
    const number = crypto.randomUUID()
    meetings.set(number, { m, end: Date.now() + LIFE })
    return [200, { id: number, m: osf.toHex(out) }]
  }
  const token = await srv.session(m)
  if (!token) throw new osf.Rejected('key replaced')
  await srv.logout(old)
  return [200, { m: osf.toHex(await m.finish()) }, token]  // both planets are gone
}

async function body(req) {
  const parts = []
  let n = 0
  for await (const p of req) { if ((n += p.length) > 10_000) throw new TypeError('too long'); parts.push(p) }
  const d = JSON.parse(Buffer.concat(parts).toString())
  if (d === null || typeof d !== 'object') throw new TypeError('not an object')
  return d
}

async function post(req) {
  if (!(req.headers['content-type'] ?? '').startsWith('application/json')) return [415, { error: 'json only' }]      // keeps other sites' forms out
  const sid = /(?:^|; )sid=([0-9a-f]+)/.exec(req.headers.cookie ?? '')?.[1]
  try {
    const d = await body(req)
    switch (req.url) {
      case '/enroll': return [200, { key: await srv.enroll(d.user) }]
      case '/meet': return await meet(d, sid)
      case '/me': return [200, { user: await srv.whoami(sid) }]
      case '/logout': await srv.logout(sid); return [200, {}, '']
      default: return [404, { error: 'not found' }]
    }
  } catch (e) {
    if (e instanceof osf.Rejected) return [401, { error: '로그인이 거부되었습니다' }]
    if (e instanceof osf.AlreadyEnrolled) return [409, { error: '이미 있는 아이디입니다' }]
    if (e instanceof osf.OsfError || e instanceof TypeError || e instanceof SyntaxError) return [400, { error: 'bad request' }]
    throw e
  }
}

createServer(async (req, res) => {
  try {
    if (req.method === 'GET') {
      const f = FILES[req.url]
      if (!f) return res.writeHead(404).end()
      return res.writeHead(200, { 'content-type': f[0] + '; charset=utf-8' }).end(await readFile(new URL(f[1], import.meta.url)))
    }
    const [code, answer, cookie] = req.method === 'POST' ? await post(req) : [405, { error: 'method' }]
    res.writeHead(code, { 'content-type': 'application/json', ...cookie !== undefined && { 'set-cookie': `sid=${cookie}; HttpOnly; SameSite=Strict; Path=/${SECURE}` } })
    res.end(JSON.stringify(answer))
  } catch (e) {
    console.error(e)
    res.writeHead(500).end()
  }
}).listen(PORT, '127.0.0.1', () => console.log(`http://localhost:${PORT}  (Ctrl+C to stop)`))
