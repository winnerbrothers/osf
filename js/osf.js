/**
 * OSF (Orbital State Function) for browsers, Node.js 20+, Deno and Bun. No dependencies.
 *
 * Copyright (c) 2026 Winner Brothers Group. All rights reserved.
 * Applicant: LEE Junghoon. Inventors: LEE Junghoon, CHOI Jong Wook, NOH Taegyeong.
 * PCT application WO 2025/127469 A1; Korean patent KR 10-2725544 B1.
 * Licensed under PolyForm Noncommercial 1.0.0 — commercial or production use
 * requires a separate commercial license. See LICENSE-COMMERCIAL.md.
 * https://github.com/winnerbrothers/osf
 *
 *   import * as osf from './osf.js'
 *   const key = osf.newKey()                              // keep it secret
 *   const box = await osf.encrypt(key, 'hello')           // await osf.decryptText(key, box) === 'hello'
 *   const tok = await osf.sign(key, 'pay 100')            // await osf.verify(key, 'pay 100', tok) === true
 *
 * Browsers offer WebCrypto only on https:// pages and localhost. Spec: spec/OSF.md
 */

const LABEL = 'OSF'
const M64 = (1n << 64n) - 1n
const te = new TextEncoder()
const td = new TextDecoder('utf-8', { fatal: true })

export class OsfError extends Error { constructor(m) { super(m); this.name = this.constructor.name } }
export class InvalidKey extends OsfError {}
/** Data failed authentication, was altered, expired or replayed. */
export class Rejected extends OsfError { get reason() { return this.message } }
export class AlreadyEnrolled extends OsfError {}
export class ServerNotAuthentic extends OsfError {}

const subtle = () => {
  if (!globalThis.crypto?.subtle) throw new OsfError('WebCrypto is unavailable: use https:// or localhost')
  return globalThis.crypto.subtle
}
const random = n => globalThis.crypto.getRandomValues(new Uint8Array(n))
const bytes = d => {
  if (typeof d === 'string') return te.encode(d)
  if (d instanceof Uint8Array) return d
  throw new TypeError('data must be a string or Uint8Array')
}
const concat = (...a) => {
  const r = new Uint8Array(a.reduce((n, x) => n + x.length, 0))
  let o = 0
  for (const x of a) { r.set(x, o); o += x.length }
  return r
}
export const toHex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('')
export const fromHex = s => {
  if (typeof s !== 'string' || s.length % 2 || !/^[0-9a-f]*$/.test(s)) throw new Rejected('malformed')
  return Uint8Array.from({ length: s.length / 2 }, (_, i) => parseInt(s.substr(i * 2, 2), 16))
}
const b64u = b => {
  let s = ''
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000))
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
const unb64u = s => {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Rejected('malformed')
  const b = Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0))
  if (b64u(b) !== s) throw new Rejected('malformed')
  return b
}
const parseT = s => {
  if (typeof s !== 'string' || !/^(0|[1-9][0-9]{0,15})$/.test(s) || !Number.isSafeInteger(+s)) throw new Rejected('malformed')
  return +s
}
const be64 = n => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b }
const u64 = (b, o = 0) => new DataView(b.buffer, b.byteOffset).getBigUint64(o)
const h16 = n => n.toString(16).padStart(16, '0')
const sha = async d => new Uint8Array(await subtle().digest('SHA-256', bytes(d)))
const shaHex = async d => toHex(await sha(d))
const hmacKey = raw => subtle().importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])
const hmac = async (raw, msg) => new Uint8Array(await subtle().sign('HMAC', await hmacKey(raw), bytes(msg)))
const aes = (raw, use) => subtle().importKey('raw', raw, 'AES-GCM', false, [use])
const seal = async (k, iv, data, aad) =>
  new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv, additionalData: bytes(aad) }, await aes(k, 'encrypt'), data))
const unseal = async (k, iv, ct, aad, why) => {
  try {
    return new Uint8Array(await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: bytes(aad) }, await aes(k, 'decrypt'), ct))
  } catch { throw new Rejected(why) }
}
/** Compare without leaking the position of the first difference (as far as JavaScript allows). */
const ctEqual = (a, b) => {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  let d = 0
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return d === 0
}

/** A shared secret key held as a non-extractable WebCrypto key: page scripts can use it but not read it. */
export class Key {
  #mac; #planet = new Map()
  constructor(t0, mac) { this.t0 = t0; this.#mac = mac }

  /** @param {string|Key} text `osfk_...` */
  static async parse(text) {
    if (text instanceof Key) return text
    let raw
    try { raw = typeof text === 'string' && text.startsWith('osfk_') ? unb64u(text.slice(5)) : null } catch { raw = null }
    if (raw?.length !== 40 || u64(raw) > BigInt(Number.MAX_SAFE_INTEGER)) throw new InvalidKey('not an osfk_ key')
    return Key.fromSeed(Number(u64(raw)), raw.subarray(8))
  }
  static async fromSeed(t0, seed) { return new Key(t0, await hmacKey(seed)) }

  /** Remember the key in this browser without storing readable key text. */
  async save(name) { await idb('readwrite', s => s.put({ t0: this.t0, mac: this.#mac }, name)) }
  /** @returns {Promise<Key|null>} */
  static async load(name) { const r = await idb('readonly', s => s.get(name)); return r ? new Key(r.t0, r.mac) : null }
  static async forget(name) { await idb('readwrite', s => s.delete(name)) }

  async mac(msg) { return new Uint8Array(await subtle().sign('HMAC', this.#mac, bytes(msg))) }
  /** Safe to show or log. */
  async fingerprint() { return toHex(await this.mac(LABEL + '|fingerprint')).slice(0, 16) }

  async planet(dev = '') {
    let p = this.#planet.get(dev)
    if (!p) {
      const a = await this.mac(`${LABEL}|planet|position|${this.t0}|${dev}`)
      const r = await this.mac(`${LABEL}|planet|rotation|${this.t0}|${dev}`)
      p = { lon: u64(a), lat: u64(a, 8), az: u64(a, 16), wh: u64(r) | 1n, wv: u64(r, 8) | 1n }
      this.#planet.set(dev, p)
    }
    return p
  }
  async state(t) {
    const p = await this.planet(), dt = BigInt(t) - BigInt(this.t0)
    return `${LABEL}|state|${t}|${h16((p.lon + p.wh * dt) & M64)}|${h16((p.lat + p.wv * dt) & M64)}|${h16(p.az)}`
  }
  async stateKey(t) { return this.mac(await this.state(t)) }
}

const idb = (mode, fn) => new Promise((res, rej) => {
  const o = indexedDB.open('osf-keys', 1)
  o.onupgradeneeded = () => o.result.createObjectStore('k')
  o.onerror = () => rej(o.error)
  o.onsuccess = () => {
    const tx = o.result.transaction('k', mode), r = fn(tx.objectStore('k'))
    tx.oncomplete = () => { o.result.close(); res(r.result) }
    tx.onerror = tx.onabort = () => { o.result.close(); rej(tx.error) }
  }
})

/** Create a key as text. Whoever has it has your access. */
export const newKey = () => 'osfk_' + b64u(concat(be64(Date.now()), random(32)))

export async function tag(key, t, nonce, domain = 'auth', aad = '') {
  if (!/^[a-z0-9_-]{1,32}$/.test(domain) || !/^[A-Za-z0-9_-]{0,128}$/.test(nonce) || !Number.isSafeInteger(t) || t < 0) {
    throw new TypeError('bad domain, nonce or time')
  }
  return toHex(await hmac(await (await Key.parse(key)).stateKey(t), `${LABEL}|tag|${domain}|${t}|${nonce}|${aad}`))
}
export async function verifyTag(key, t, nonce, candidate, domain = 'auth', aad = '') {
  const k = await Key.parse(key)
  try { return ctEqual(await tag(k, t, nonce, domain, aad), candidate) } catch (e) { if (e instanceof TypeError) return false; throw e }
}

/** Authenticate data. Both sides need the same key, so it proves nothing to third parties. */
export async function sign(key, data, purpose = 'data', now = Date.now()) {
  const n = toHex(random(16))
  return `osfs.${now}.${n}.` + await tag(key, now, n, purpose, await shaHex(data))
}
export async function verify(key, data, token, { purpose = 'data', maxAgeMs = null, now = Date.now() } = {}) {
  if (maxAgeMs !== null) span(maxAgeMs)
  const k = await Key.parse(key), p = typeof token === 'string' ? token.split('.') : []
  if (p.length !== 4 || p[0] !== 'osfs') return false
  let t
  try { t = parseT(p[1]) } catch { return false }
  if (maxAgeMs !== null && (now - t < -1000 || now - t > maxAgeMs)) return false
  return verifyTag(k, t, p[2], p[3], purpose, await shaHex(data))
}

const withAad = (head, aad) => concat(te.encode(head + '|'), bytes(aad))
export async function encrypt(key, data, aad = '') {
  const k = await Key.parse(key), t = Date.now(), salt = random(16), iv = random(12)
  const head = `osfe.${t}.${b64u(salt)}`
  const ek = await hmac(await k.stateKey(t), `${LABEL}|enc|${toHex(salt)}`)
  return `${head}.` + b64u(concat(iv, await seal(ek, iv, bytes(data), withAad(head, aad))))
}
/** @returns {Promise<Uint8Array>} Throws Rejected if the key is wrong or anything was altered. */
export async function decrypt(key, box, aad = '') {
  const k = await Key.parse(key), p = typeof box === 'string' ? box.split('.') : []
  if (p.length !== 4 || p[0] !== 'osfe') throw new Rejected('malformed')
  const t = parseT(p[1]), salt = unb64u(p[2]), raw = unb64u(p[3])
  if (salt.length !== 16 || raw.length < 28) throw new Rejected('malformed')
  const ek = await hmac(await k.stateKey(t), `${LABEL}|enc|${toHex(salt)}`)
  return unseal(ek, raw.subarray(0, 12), raw.subarray(12), withAad(`osfe.${p[1]}.${p[2]}`, aad), 'wrong key or altered data')
}
export const decryptText = async (key, box, aad = '') => new TextDecoder('utf-8', { ignoreBOM: true }).decode(await decrypt(key, box, aad))

const CHUNK = 65536, FILEMAGIC = 'OSFFILE\n'
const fileKey = async (k, head) => hmac(await k.stateKey(Number(u64(head, 8))), `${LABEL}|file|${toHex(head.subarray(16))}`)
const asBlob = d => {
  if (d instanceof Blob) return d
  if (d instanceof Uint8Array) return new Blob([d])
  throw new TypeError('a Blob, File or Uint8Array is needed')               // not a string: it could be meant as a path
}
const chunks = async (blob, at, size, out, fn) => {
  const n = Math.max(1, Math.ceil((blob.size - at) / size))
  for (let i = 0; i < n; i++) {
    const part = new Uint8Array(await blob.slice(at + i * size, at + (i + 1) * size).arrayBuffer())
    if (part.length !== Math.max(0, Math.min(size, blob.size - at - i * size))) throw new OsfError('the file changed while it was read')
    out.push(await fn(concat(new Uint8Array(3), be64(i), Uint8Array.of(i === n - 1 ? 1 : 0)), part))
    if (out.length === 256) out.splice(0, 256, new Blob(out))              // lets the browser move the finished part out of memory
  }
  return new Blob(out)
}
/** Encrypt a Blob or File of any size. Every language decrypts the result with its decrypt-file function. */
export async function encryptFile(key, file) {
  file = asBlob(file)
  const k = await Key.parse(key), head = concat(te.encode(FILEMAGIC), be64(Date.now()), random(16)), ek = await fileKey(k, head)
  return chunks(file, 0, CHUNK, [head], (iv, part) => seal(ek, iv, part, head))
}
/** The Blob is returned only if the whole file is authentic. */
export async function decryptFile(key, file) {
  file = asBlob(file)
  const k = await Key.parse(key), head = new Uint8Array(await file.slice(0, 32).arrayBuffer())
  if (head.length !== 32 || !te.encode(FILEMAGIC).every((x, i) => x === head[i]) || u64(head, 8) > BigInt(Number.MAX_SAFE_INTEGER)) throw new Rejected('not an OSF file')
  const ek = await fileKey(k, head)
  return chunks(file, 32, CHUNK + 16, [], (iv, part) => unseal(ek, iv, part, head, 'wrong key, altered or truncated file'))
}

const ROUNDS = 600000
const pbkdf = async (pw, salt) => new Uint8Array(await subtle().deriveBits(
  { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ROUNDS }, await subtle().importKey('raw', te.encode(pw), 'PBKDF2', false, ['deriveBits']), 256))
/** Protect key text with a password, for backups. Strength is the strength of the password. */
export async function lockKey(keyText, password) {
  await Key.parse(keyText)
  if (typeof keyText !== 'string') throw new TypeError('needs the key text')
  const salt = random(16), iv = random(12), head = `osfl.${ROUNDS}.${b64u(salt)}`
  return `${head}.` + b64u(concat(iv, await seal(await pbkdf(password, salt), iv, te.encode(keyText), head)))
}
export async function unlockKey(locked, password) {
  const p = typeof locked === 'string' ? locked.split('.') : []
  if (p.length !== 4 || p[0] !== 'osfl' || p[1] !== String(ROUNDS)) throw new Rejected('malformed')
  const salt = unb64u(p[2]), raw = unb64u(p[3])
  if (salt.length !== 16 || raw.length < 28) throw new Rejected('malformed')
  return td.decode(await unseal(await pbkdf(password, salt), raw.subarray(0, 12), raw.subarray(12), `osfl.${p[1]}.${p[2]}`, 'wrong password or altered data'))
}

// ---------------------------------------------------------------------------
// Passwordless mutual login (spec section 8)
// ---------------------------------------------------------------------------

export class LoginClient {
  #k; #cn = null; #site
  /** @param {string|Key} key  @param {{site?: string}} o site: the address this program is connected to, e.g. location.origin.
   *  login() uses the origin of its URL. Never take the site from the server's answer. */
  constructor(user, key, { site } = {}) { this.user = user; this.#k = Key.parse(key); this.#k.catch(() => {}); this.#site = site }
  start() { this.#cn = toHex(random(32)); return { user: this.user, nonce: this.#cn } }
  /** Verifies the server first; only then produces our own proof. */
  async answer(h, site = this.#site ?? '') {
    const t0 = performance.now(), cn = this.#cn, k = await this.#k
    if (!cn) throw new OsfError('call start() first')
    this.#cn = null
    if (!Number.isSafeInteger(h?.time) || typeof h.id !== 'string' || !isNonce(h.nonce)) throw new ServerNotAuthentic('malformed server answer')
    const u = await shaHex(this.user)
    if (!await verifyTag(k, h?.time, h?.nonce, h?.proof, 'login-s', `${u}|${h?.id}|${cn}|${site}`)) throw new ServerNotAuthentic('server proof is wrong or made for another site')
    const t = h.time + Math.floor(performance.now() - t0)
    return { id: h.id, time: t, tag: await tag(k, t, cn, 'login-c', `${u}|${h.id}|${h.nonce}|${site}`) }
  }
  /** Whole login over HTTP: POSTs JSON to two URLs of your server. */
  async login(challengeUrl, loginUrl, init = {}) {
    const post = async (url, body) => {
      const r = await fetch(url, { ...init, method: 'POST', headers: { ...init.headers, 'content-type': 'application/json' }, body: JSON.stringify(body) })
      if (!r.ok) throw new Rejected(`login refused (HTTP ${r.status})`)
      return r.json()
    }
    const site = this.#site ?? new URL(challengeUrl, globalThis.location?.href).origin
    return post(loginUrl, await this.answer(await post(challengeUrl, this.start()), site))
  }
}

/** Keeps data in memory. For several processes implement the same seven methods over your database. */
export class MemoryStore {
  #m = new Map()
  async put(kind, id, val, ttlMs = null, grp = '') { this.#m.set(`${kind}|${id}`, { val, grp, kind, exp: ttlMs === null ? Infinity : Date.now() + ttlMs }) }
  async add(kind, id, val, ttlMs = null, grp = '') {
    const e = this.#m.get(`${kind}|${id}`)
    if (e && e.exp > Date.now()) return false
    this.#m.set(`${kind}|${id}`, { val, grp, kind, exp: ttlMs === null ? Infinity : Date.now() + ttlMs })
    return true
  }
  async get(kind, id) { const e = this.#m.get(`${kind}|${id}`); return e && e.exp > Date.now() ? e.val : null }
  async take(kind, id) { const e = this.#m.get(`${kind}|${id}`); this.#m.delete(`${kind}|${id}`); return e && e.exp > Date.now() ? e.val : null }
  async delete(kind, id) { return this.#m.delete(`${kind}|${id}`) }
  async deleteGroup(kind, grp) { let n = 0; for (const [k, e] of this.#m) if (e.kind === kind && e.grp === grp) { this.#m.delete(k); n++ } return n }
  async purge() { const now = Date.now(); for (const [k, e] of this.#m) if (e.exp <= now) this.#m.delete(k) }
}

/** A time in milliseconds. Text would be joined to a number instead of added, and NaN would switch a limit off. */
const span = v => { if (typeof v !== 'number' || !(v >= 0 && v <= Number.MAX_SAFE_INTEGER || v === Infinity)) throw new TypeError('a time has 0 to 2^53-1 milliseconds, or Infinity'); return v }
/** A name both kinds of login accept. */
const isName = (s, site) => typeof s === 'string' && /^[^|\n]{1,128}$/u.test(s) && s !== site
const isNonce = s => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s)

export class LoginServer {
  #m; #store; #delta; #ttl; #site
  /** @param master key that encrypts user keys at rest; keep it out of the database
   *  @param o site: the address users connect to, e.g. 'https://example.com'. Set it: without it, a site that relays
   *  messages between a user and this server in real time can take over the login. */
  constructor(master, store = new MemoryStore(), { deltaMs = 5000, sessionTtlMs = 12 * 3600_000, site = '' } = {}) {
    this.#site = site; this.#m = Key.parse(master); this.#m.catch(() => {}); this.#store = store; this.#delta = span(deltaMs); this.#ttl = span(sessionTtlMs)
  }
  /** Create a user. Returns the key text; deliver it once over HTTPS. */
  async enroll(user, keyText = newKey()) {
    if (!isName(user, this.#site)) throw new TypeError("a user name has 1 to 128 characters without '|' and line breaks")
    await Key.parse(keyText)
    if (!await this.#store.add('user', await shaHex(user), await encrypt(await this.#m, keyText, 'user|' + user))) throw new AlreadyEnrolled(user)
    return keyText
  }
  async isEnrolled(user) { return await this.#store.get('user', await shaHex(user)) !== null }
  /** Give an existing user a new key in one step and end all sessions. Returns the new key text.
   *  Ask for a login with the old key first; a session alone should not be enough. */
  async replaceKey(user, keyText = newKey()) {
    await Key.parse(keyText)
    if (!await this.isEnrolled(user)) throw new TypeError('no such user')
    await this.#store.put('user', await shaHex(user), await encrypt(await this.#m, keyText, 'user|' + user))
    await this.logoutEverywhere(user)
    return keyText
  }
  async remove(user) { await this.#store.delete('user', await shaHex(user)); await this.logoutEverywhere(user) }
  async #userKey(user) {
    return this.#open(user, await this.#store.get('user', await shaHex(user)))
  }
  async #open(user, r) {
    return r === null ? null : Key.parse(await decryptText(await this.#m, r, 'user|' + user))
  }
  /**
   * Our side of a meeting (spec section 10) with this user, whose browser calls Meeting.request(key, user, site, act).
   * When it is `ready`, call session(m) for a login, or holds(m) before carrying out another act.
   * Names nobody has are refused like a wrong key.
   */
  async meet(user, acts = ['login'], opt = {}) {
    if (!this.#site) throw new OsfError('the option site is needed: it is the name of this server in a meeting')
    if (!isName(user, this.#site)) throw new Rejected('malformed')
    const rec = await this.#store.get('user', await shaHex(user))
    const key = await this.#open(user, rec) ?? await Key.fromSeed(0, await (await this.#m).mac('dummy|' + user))
    const m = Meeting.accept(key, this.#site, user, acts, { deltaMs: this.#delta, ...opt })
    m.note = [user, rec]
    return m
  }
  /** The planets of this meeting have met and are alive, and the user's key has not been replaced since. */
  async holds(m) { return m.ready && m.alive && m.note[1] !== null && await this.#store.get('user', await shaHex(m.note[0])) === m.note[1] }
  /** Session token for the user of a meeting with the act "login", or null. @returns {Promise<string|null>} */
  async session(m) {
    if (m.act !== 'login' || !await this.holds(m)) return null
    await this.#store.purge()
    const token = toHex(random(32)), u = await shaHex(m.note[0])      // only its hash is stored
    await this.#store.put('sess', await shaHex(token), m.note[0], this.#ttl, u)
    if (!await this.holds(m)) { await this.logout(token); return null }     // key replaced or user removed meanwhile
    return token
  }
  async challenge(user, clientNonce) {
    if (typeof user !== 'string' || user === '' || [...user].length > 256 || !isNonce(clientNonce)) throw new Rejected('malformed')
    await this.#store.purge()
    const key = await this.#userKey(user) ?? await Key.fromSeed(0, await (await this.#m).mac('dummy|' + user))
    const id = toHex(random(16)), nonce = toHex(random(32)), time = Date.now()
    await this.#store.put('chal', id, JSON.stringify([user, clientNonce, nonce, time]), 60_000)
    return { id, nonce, time, proof: await tag(key, time, nonce, 'login-s', `${await shaHex(user)}|${id}|${clientNonce}|${this.#site}`) }
  }
  /** @returns {Promise<string|null>} session token */
  async login(a) {
    if (!a || typeof a !== 'object' || typeof a.id !== 'string' || !Number.isSafeInteger(a.time)) return null
    const rec = await this.#store.take('chal', a.id)           // single use, consumed even on failure
    if (rec === null) return null
    const [user, cn, sn, ts] = JSON.parse(rec), u = await shaHex(user)
    const enrolled = await this.#store.get('user', u), key = await this.#open(user, enrolled), age = Date.now() - a.time
    if (!key || a.time < ts || age < -1000 || age > this.#delta) return null
    if (!await verifyTag(key, a.time, cn, a.tag, 'login-c', `${u}|${a.id}|${sn}|${this.#site}`)) return null
    const token = toHex(random(32))                            // only its hash is stored
    await this.#store.put('sess', await shaHex(token), user, this.#ttl, u)
    if (await this.#store.get('user', u) !== enrolled) { await this.logout(token); return null }   // key replaced or user removed meanwhile
    return token
  }
  async whoami(token) { return isNonce(token) ? this.#store.get('sess', await shaHex(token)) : null }
  async logout(token) { return isNonce(token) && this.#store.delete('sess', await shaHex(token)) }
  async logoutEverywhere(user) { return this.#store.deleteGroup('sess', await shaHex(user)) }
}

// ---------------------------------------------------------------------------
// Transactions
// ---------------------------------------------------------------------------

const whole = s => { if (/\p{Surrogate}/u.test(s)) throw new TypeError('text with half a character') }
const byCodePoint = (a, b) => {
  const x = [...a], y = [...b]
  for (let i = 0; i < x.length && i < y.length; i++) if (x[i] !== y[i]) return x[i].codePointAt(0) - y[i].codePointAt(0)
  return x.length - y.length
}
/** Plain JSON data only: a Date, a Map or an object of a class would be signed without its contents. */
export function canonicalTx(v) {
  if (typeof v === 'number' && !Number.isSafeInteger(v)) throw new TypeError('use integers (smallest unit) or strings for amounts')
  if (v === null || typeof v !== 'object') {
    if (!['string', 'number', 'boolean'].includes(typeof v) && v !== null) throw new TypeError('not JSON data')
    if (typeof v === 'string') whole(v)
    return JSON.stringify(Object.is(v, -0) ? 0 : v)
  }
  // What would be left out: names that are symbols, hidden or added to an array.
  if (Object.getOwnPropertySymbols(v).length || Object.getOwnPropertyNames(v).length !== Object.keys(v).length + (Array.isArray(v) ? 1 : 0)) throw new TypeError('not JSON data')
  if (Array.isArray(v) && Object.keys(v).length !== v.length) throw new TypeError('not JSON data')
  if (Array.isArray(v)) return `[${Array.from(v, x => canonicalTx(x)).join(',')}]`
  const p = Object.getPrototypeOf(v)
  if (p !== null && !(Object.hasOwn(p, 'isPrototypeOf') && Object.getPrototypeOf(p) === null)) throw new TypeError('not JSON data')
  Object.keys(v).forEach(whole)
  return `{${Object.keys(v).sort(byCodePoint).map(k => `${JSON.stringify(k)}:${canonicalTx(v[k])}`).join(',')}}`
}
export const signTx = (key, tx) => sign(key, canonicalTx(tx), 'tx')
export class TxVerifier {
  #purge = 0
  constructor(store = new MemoryStore(), maxAgeMs = 60_000) { this.store = store; this.maxAgeMs = span(maxAgeMs) }
  /** Accepts each signed transaction once. False also for data that cannot be a transaction, such as an amount with a decimal point. */
  async accept(key, tx, token) {
    let s
    try { s = canonicalTx(tx) } catch { return false }                     // TypeError, or RangeError for data nested too deeply
    if (!await verify(key, s, token, { purpose: 'tx', maxAgeMs: this.maxAgeMs })) return false
    if (Date.now() >= this.#purge) { this.#purge = Date.now() + 60_000; await this.store.purge?.() }
    return this.store.add('tx', await shaHex(token), '1', this.maxAgeMs * 2 + 2000)
  }
}

// ---------------------------------------------------------------------------
// Device link (spec section 9), suite X25519. Peers in Python must choose suite="X25519".
// Needs WebCrypto X25519: Node 20+, and current versions of the major browsers.
// ---------------------------------------------------------------------------

const TURN = 2 * Math.PI
const toU64 = rad => { let f = rad / TURN; f -= Math.floor(f); return BigInt(Math.floor(f * 2 ** 53)) << 11n & M64 }
const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
const cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]
const clamp = x => Math.max(-1, Math.min(1, x))

/** A planet token made for one connection (patent: 플래닛 토큰). */
export class PlanetToken {
  constructor(addr, t1, lon, lat, az, wh, wv) { Object.assign(this, { addr, t1, lon, lat, az, wh, wv }) }
  static address(t1, lon, lat, az) { return shaHex(`${LABEL}|addr|${t1}|${h16(lon)}|${h16(lat)}|${h16(az)}`) }
  /** Give the stored planet a fresh random axis and express its point relative to that axis. */
  static async create(key, dev, t1) {
    const p = await key.planet(dev), r = random(40), part = i => Number(u64(r, i)) / 2 ** 64
    const lat = Math.asin(clamp(Number(p.lat) / 2 ** 63 - 1)), lon = Number(p.lon) / 2 ** 64 * TURN
    const pt = [Math.cos(lat) * Math.cos(lon), Math.cos(lat) * Math.sin(lon), Math.sin(lat)]
    const z = part(0) * 2 - 1, a = part(8) * TURN, s = Math.sqrt(Math.max(0, 1 - z * z)), ax = [s * Math.cos(a), s * Math.sin(a), z]
    let e1 = cross(ax, Math.abs(z) < 0.9 ? [0, 0, 1] : [1, 0, 0])
    const n = Math.sqrt(dot(e1, e1)); e1 = e1.map(x => x / n)
    const e2 = cross(ax, e1)
    const nlon = toU64(Math.atan2(dot(pt, e2), dot(pt, e1))), nlat = toU64(Math.asin(clamp(dot(pt, ax))))
    const naz = (toU64(Math.atan2(e1[2], e2[2])) + u64(r, 32)) & M64
    return new PlanetToken(await PlanetToken.address(t1, nlon, nlat, naz), t1, nlon, nlat, naz, u64(r, 16) | 1n, u64(r, 24) | 1n)
  }
  at(t) { const dt = BigInt(t) - BigInt(this.t1); return [(this.lon + this.wh * dt) & M64, (this.lat + this.wv * dt) & M64, this.az] }
  predict(t) { return shaHex(`${LABEL}|pred|${this.addr}|${t}|${this.at(t).map(h16).join('|')}`) }
  info() { return `${this.addr}|${this.t1}|${[this.lon, this.lat, this.az, this.wh, this.wv].map(h16).join('|')}` }
  static async parse(s) {
    const f = s.split('|')
    if (f.length !== 7 || f.slice(2).some(x => !/^[0-9a-f]{16}$/.test(x))) throw new Rejected('malformed')
    const t1 = parseT(f[1]), v = f.slice(2).map(x => BigInt('0x' + x))
    if (!ctEqual(f[0], await PlanetToken.address(t1, v[0], v[1], v[2]))) throw new Rejected('token address mismatch')
    return new PlanetToken(f[0], t1, ...v)
  }
}

const WINDOW = 1024, MAX_FRAMES = 2 ** 32
const frameKey = (k, tok, head, t) => hmac(k, concat(head, ...tok.at(t).map(be64)))

/** Established channel. Losing or reordering frames is harmless. */
export class Channel {
  #tk; #rk; #tt; #rt; #base; #mono; #seq = 0; #hi = -1; #seen = new Set()
  constructor(tk, rk, tt, rt, base, mono, deltaMs, expires, session) {   // link time was `base` at `mono`
    this.#mono = mono; this.#tk = tk; this.#rk = rk; this.#tt = tt; this.#rt = rt; this.#base = base; this.deltaMs = deltaMs; this.expires = expires; this.session = session
  }
  time() { return Math.floor(this.#base + performance.now() - this.#mono) }
  static async frame(k, tok, type, seq, t, data) {
    const head = concat(Uint8Array.of(1, type), be64(seq), be64(t))
    return concat(head, await seal(await frameKey(k, tok, head, t), concat(new Uint8Array(4), be64(seq)), bytes(data), head))
  }
  async seal(data, type = 0) {
    const t = this.time()
    if (!this.#tk || t >= this.expires || this.#seq >= MAX_FRAMES) throw new OsfError('channel expired: make a new link')
    return Channel.frame(this.#tk, this.#tt, type, this.#seq++, t, data)
  }
  async open(frame) { return (await this.openTyped(frame)).data }
  /** Throws Rejected with reason malformed|expired|stale|replay|forged */
  async openTyped(f) {
    if (!(f instanceof Uint8Array) || f.length < 34 || f[0] !== 1) throw new Rejected('malformed')
    const head = f.slice(0, 18), bs = u64(head, 2), bt = u64(head, 10), now = this.time()
    if (!this.#rk || now >= this.expires) throw new Rejected('expired')
    if (bt > BigInt(Number.MAX_SAFE_INTEGER) || Math.abs(now - Number(bt)) > this.deltaMs) throw new Rejected('stale')
    const seq = Number(bs), t = Number(bt), used = () => seq >= MAX_FRAMES || seq <= this.#hi - WINDOW || this.#seen.has(seq)
    if (used()) throw new Rejected('replay')
    const data = await unseal(await frameKey(this.#rk, this.#rt, head, t), concat(new Uint8Array(4), be64(seq)), f.slice(18), head, 'forged')
    if (used()) throw new Rejected('replay')                   // the same frame may have been opened while we awaited
    this.#seen.add(seq)
    if (seq > this.#hi) {
      this.#hi = seq
      if (this.#seen.size > 2 * WINDOW) for (const s of this.#seen) if (s <= seq - WINDOW) this.#seen.delete(s)
    }
    return { type: f[1], data }
  }
  /** Forget the keys and both planets. */
  close() { this.#tk = this.#rk = this.#tt = this.#rt = null }
}

const X = { name: 'X25519' }
const pubHex = async kp => toHex(new Uint8Array(await subtle().exportKey('raw', kp.publicKey)))
const dh = async (kp, hex) => {
  try {
    const ss = new Uint8Array(await subtle().deriveBits({ name: 'X25519', public: await subtle().importKey('raw', fromHex(hex), X, false, []) }, kp.privateKey, 256))
    if (ss.every(b => b === 0)) throw 0
    return ss
  } catch { throw new Rejected('malformed') }
}

/** Handshake: connect().hello(), then pass messages through step() until it returns null. */
export class Link {
  #k; #n = 0; #dead = false; #busy = false; #s = {}
  channel = null; rttMs = null; planets = null
  constructor(key, me, peer, ini, { deltaMs = 2000, activeMs = 3600_000, maxRttMs = null } = {}) {
    for (const id of [me, peer]) if (typeof id !== 'string' || !/^[^|\n]{1,128}$/u.test(id)) throw new TypeError('bad device id')
    if (me === peer) throw new TypeError('the two device ids must differ')
    span(deltaMs); span(activeMs); if (maxRttMs !== null) span(maxRttMs)
    this.#k = Key.parse(key); this.#k.catch(() => {})
    Object.assign(this, { me, peer, ini, deltaMs, activeMs, maxRttMs })
  }
  static connect(key, me, peer, opt) { return new Link(key, me, peer, true, opt) }
  static accept(key, me, peer, opt) { return new Link(key, me, peer, false, opt) }

  /** @returns {Promise<Uint8Array>} */
  async hello() {
    if (!this.ini || this.#n) throw new OsfError('hello() is the first call on the connecting side')
    this.#n = 1
    const s = this.#s, nb = toHex(random(32))
    s.kp = await subtle().generateKey(X, false, ['deriveBits'])
    s.tb = Date.now()
    s.m1 = `1|X25519|${this.peer}|${this.me}|${nb}|${s.tb}|${await pubHex(s.kp)}`
    const g = await tag(await this.#k, s.tb, nb, 'link1', await shaHex(s.m1))
    s.mono = s.start = performance.now()
    return te.encode(JSON.stringify({ m: s.m1, tag: g }))
  }
  /** @returns {Promise<Uint8Array|null>} */
  async step(msg) {
    const arrived = performance.now()
    if (this.#dead) throw new Rejected('handshake already failed')
    if (this.#busy) throw new OsfError('step() is still running')
    if (this.#n && arrived - this.#s.start > 30_000) { this.#dead = true; this.#s = {}; throw new Rejected('handshake took too long') }
    const f = this.ini ? { 1: this.#on2, 3: this.#on4, 5: this.#on6 }[this.#n] : { 0: this.#on1, 2: this.#on3, 4: this.#on5 }[this.#n]
    if (!f) throw new OsfError('unexpected message')
    this.#busy = true
    try {
      const r = await f.call(this, td.decode(msg), arrived)
      this.#n = r === null || this.#n === 4 ? 6 : this.#n + 2
      return r === null ? null : te.encode(r)
    } catch (e) {
      this.#dead = true; this.#s = {}
      throw e instanceof OsfError ? e : new Rejected('handshake failed')
    } finally { this.#busy = false }
  }
  #fields(msg, second, n) {
    const d = JSON.parse(msg), f = typeof d?.m === 'string' && typeof d[second] === 'string' ? d.m.split('|') : []
    if (f.length !== n || f[0] !== '1' || !isNonce(f[n - 1])) throw new Rejected('malformed')
    return [d.m, d[second], f]
  }
  async #on1(msg) {
    const [m1, g, f] = this.#fields(msg, 'tag', 7), k = await this.#k, s = this.#s
    if (!await verifyTag(k, parseT(f[5]), f[4], g, 'link1', await shaHex(m1))) throw new Rejected('request not authentic')
    if (f[1] !== 'X25519' || f[2] !== this.me || f[3] !== this.peer) throw new Rejected('wrong suite or identity')
    const kp = await subtle().generateKey(X, false, ['deriveBits']), ss = await dh(kp, f[6]), pub = await pubHex(kp)
    // The wall clock is read once; a later clock correction cannot disturb the link.
    s.ta = s.peerT = Date.now(); s.mono = s.start = s.peerM = performance.now()
    const m2 = `1|${toHex(random(32))}|${s.ta}|${pub}`
    await this.#keys(m1, m2, ss)
    s.t1 = await PlanetToken.create(k, this.me, s.ta)                          // claim 9 (a)
    return JSON.stringify({ m: m2, box: await this.#seal(s.hsA, 2, s.t1.info()) })
  }
  async #on2(msg, arrived) {
    const s = this.#s, rtt = arrived - s.mono, [m2, box, f] = this.#fields(msg, 'box', 4)
    await this.#keys(s.m1, m2, await dh(s.kp, f[3])); s.kp = null
    s.t1 = await PlanetToken.parse(await this.#open(s.hsA, 2, box))
    if (s.t1.t1 !== parseT(f[2])) throw new Rejected('malformed')
    this.#sample(rtt, s.t1.t1)
    const t2 = s.t1.t1 + Math.floor(performance.now() - arrived)               // never ahead of the peer's clock
    const out = await this.#seal(s.hsB, 3, `${t2}|${await s.t1.predict(t2)}`)  // claim 9 (b)
    s.mono = performance.now()
    return out
  }
  async #on3(msg, arrived) {
    const s = this.#s, rtt = arrived - s.mono
    await this.#check(await this.#open(s.hsB, 3, msg), s.t1, s.ta + rtt + 50)
    this.#sample(rtt)
    s.mono = performance.now()
    return this.#seal(s.hsA, 4, `connect|${this.#linktime()}`)
  }
  async #on4(msg, arrived) {
    const s = this.#s, rtt = arrived - s.mono, f = (await this.#open(s.hsA, 4, msg)).split('|')
    if (f.length !== 2 || f[0] !== 'connect') throw new Rejected('malformed')
    this.#sample(rtt, parseT(f[1]))
    this.#relayCheck()
    s.t2 = await PlanetToken.create(await this.#k, this.me, this.#linktime())  // claim 9 (c)
    return this.#seal(s.hsB, 5, s.t2.info())
  }
  async #on5(msg, arrived) {
    const s = this.#s, rtt = arrived - s.mono
    s.t2 = await PlanetToken.parse(await this.#open(s.hsB, 5, msg))
    this.#sample(rtt)
    this.#relayCheck()
    const t2 = Math.max(s.t2.t1, this.#linktime()), out = await this.#seal(s.hsA, 6, `${t2}|${await s.t2.predict(t2)}`)
    await this.#finish()
    return out
  }
  async #on6(msg) {
    const s = this.#s
    await this.#check(await this.#open(s.hsA, 6, msg), s.t2, this.#linktime() + this.rttMs + 50)
    await this.#finish()
    return null
  }
  async #check(m, tok, latest) {
    const f = m.split('|'), t = parseT(f[0])
    if (f.length !== 2 || t < tok.t1 || t > latest || !ctEqual(await tok.predict(t), f[1])) throw new Rejected('prediction does not match')
  }
  #linktime(now = performance.now()) { const s = this.#s; return Math.floor(s.peerT + now - s.peerM) }
  /** Keep the shortest of two round trips: its midpoint estimate is wrong by at most rtt/2. */
  #sample(rtt, peerT = null) {
    if (this.rttMs !== null && rtt >= this.rttMs) return
    this.rttMs = rtt
    if (peerT !== null) { this.#s.peerT = peerT; this.#s.peerM = this.#s.mono + rtt / 2 }
  }
  #relayCheck() { if (this.maxRttMs !== null && this.rttMs > this.maxRttMs) throw new Rejected('round trip too long (possible relay)') }
  async #keys(m1, m2, ikm) {
    const s = this.#s
    s.th = await sha(`${m1}\n${m2}`)
    s.prk = await hmac(await (await this.#k).mac(`${LABEL}|link|${toHex(s.th)}`), ikm)
    s.hsA = await this.#expand('osf hs a>b', s.th); s.hsB = await this.#expand('osf hs b>a', s.th)
  }
  #expand(label, th) { return hmac(this.#s.prk, concat(te.encode(label), th, Uint8Array.of(1))) }
  async #seal(k, n, str) { const iv = new Uint8Array(12); iv[11] = n; return toHex(await seal(k, iv, te.encode(str), this.#s.th)) }
  async #open(k, n, hex) { const iv = new Uint8Array(12); iv[11] = n; return td.decode(await unseal(k, iv, fromHex(hex), this.#s.th, 'handshake failed')) }
  async #finish() {
    const s = this.#s, th = await sha(concat(s.th, await sha(s.t1.info()), await sha(s.t2.info())))
    const ka = await this.#expand('osf ch a>b', th), kb = await this.#expand('osf ch b>a', th)
    const exp = Math.min(s.t1.t1, s.t2.t1) + this.activeMs, id = toHex(th).slice(0, 16)
    const m = performance.now(), base = this.#linktime(m)
    this.channel = this.ini ? new Channel(kb, ka, s.t2, s.t1, base, m, this.deltaMs, exp, id)
      : new Channel(ka, kb, s.t1, s.t2, base, m, this.deltaMs, exp, id)
    this.planets = [s.t1.addr, s.t2.addr]
    this.#s = {}
  }
}

// ---------------------------------------------------------------------------
// Meeting (spec section 10): two planets made for one act, gone when it is done.
// ---------------------------------------------------------------------------

const DATA = 0, ACT = 1, FINAL = 2

/**
 *   const door = Meeting.accept(key, 'door', 'phone', ['open'])
 *   const phone = Meeting.request(key, 'phone', 'door', 'open')
 *   let m = await phone.start()                         // pass messages back and forth until step() returns null
 *
 * Ends with finish() on either side, end(), idleMs without a valid message from the peer (null: no limit), or activeMs.
 * Forged or damaged messages are refused and do not end it.
 */
export class Meeting {
  #link; #ch = null; #allowed; #idle; #heard = 0; #busy = false
  ready = false; planets = null
  /** For the program that uses it. */
  note = null
  constructor(link, act, data, allowed, idleMs) { this.#link = link; this.peer = link.peer; this.act = act; this.data = data; this.#allowed = allowed; this.#idle = idleMs === null ? null : span(idleMs) }

  static request(key, me, peer, act, data = '', { idleMs = 60_000, ...opt } = {}) {
    const n = te.encode(act).length
    if (typeof act !== 'string' || n < 1 || n > 64) throw new TypeError('an act has a name of 1 to 64 bytes')
    return new Meeting(Link.connect(key, me, peer, opt), act, bytes(data), null, idleMs)
  }
  static accept(key, me, peer, allowed, { idleMs = 60_000, ...opt } = {}) {
    if (typeof allowed === 'string') throw new TypeError('allowed is a list of act names')
    return new Meeting(Link.accept(key, me, peer, opt), null, new Uint8Array(0), new Set(allowed), idleMs)
  }

  start() { return this.#there().hello() }
  /** @returns {Promise<Uint8Array|null>} the next message for the peer, or null when there is nothing to send; then `ready` is true */
  async step(msg) {
    const link = this.#there()
    if (this.#busy) throw new OsfError('step() is still running')
    if (this.ready) throw new OsfError('the planets have met: use say() and hear()')
    this.#busy = true
    try {
      if (!this.#ch) {
        let out
        try { out = await link.step(msg) } catch (e) { if (e instanceof Rejected) this.end(); throw e }
        if (!this.#link) { link.channel?.close(); throw new Rejected('the planets are gone') }        // end() was called meanwhile
        if (link.channel) {
          this.#ch = link.channel; this.#heard = performance.now(); this.planets = link.planets
          if (!this.#allowed) {
            const a = te.encode(this.act)
            out = await this.#ch.seal(concat(Uint8Array.of(a.length), a, this.data), ACT)
            this.#there()
            this.ready = true
          }
        }
        return out
      }
      const { type, data: d } = await this.#ch.openTyped(msg)
      this.#there()
      let act = null
      if (type === ACT && d[0] >= 1 && d[0] <= 64 && d.length > d[0]) try { act = td.decode(d.subarray(1, 1 + d[0])) } catch { /* refused below */ }
      if (act === null || !this.#allowed.has(act)) { this.end(); throw new Rejected(act === null ? 'malformed' : 'act not allowed') }
      this.act = act; this.data = d.slice(1 + d[0]); this.ready = true; this.#heard = performance.now()
      return null
    } finally { this.#busy = false }
  }

  say(data) { return this.#channel().seal(data, DATA) }
  /** Data from the peer. After the peer's finish() the planets are gone and `alive` is false. */
  async hear(msg) {
    const { type, data } = await this.#channel().openTyped(msg)
    this.#heard = performance.now()
    if (type !== DATA && type !== FINAL) throw new Rejected('malformed')
    if (type === FINAL) this.end()
    return data
  }
  /** Last message of the act. This side's planets are gone at once, the peer's when the message arrives. */
  async finish(data = '') { const out = this.#channel().seal(data, FINAL); this.end(); return out }
  /** Forget both planets and all keys. JavaScript cannot guarantee that memory is wiped. */
  end() { this.#ch?.close(); this.#link = this.#ch = null }
  get alive() {
    const c = this.#ch
    if (c && (c.time() >= c.expires || this.#idle !== null && performance.now() - this.#heard > this.#idle)) this.end()
    return this.#ch !== null
  }
  #there() {
    if (this.#ch && !this.alive || !this.#link) throw new Rejected('the planets are gone')
    return this.#link
  }
  #channel() {
    if (!this.alive && !this.#link) throw new Rejected('the planets are gone')
    if (!this.ready) throw new OsfError('the planets have not met yet')
    return this.#ch
  }
}

// ---------------------------------------------------------------------------
// Storage planet (spec section 11): data with a limited life. The owner keeps the planet, the file may be copied anywhere.
// ---------------------------------------------------------------------------

const PIECE = 1 << 20, STORAGE = 'osf.storage', STORMAGIC = 'OSFSTOR\n'
const pieceAad = (id, i, last) => concat(id, be64(i), Uint8Array.of(last ? 1 : 0))
const index = b => { const n = u64(b); if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw new Rejected('malformed'); return Number(n) }

export class StoragePlanet {
  #seed = random(32); #loaded = false; #end                // #end: on the monotonic clock, so that setting the clock back does not add to the life
  id = random(16); born = Date.now()
  /** @param {number} size most bytes it can carry @param {number} lifeMs from now @param {string} recipient */
  constructor(size, lifeMs, recipient) {
    if (!Number.isSafeInteger(size) || size < 0 || !Number.isSafeInteger(lifeMs) || lifeMs <= 0 || typeof recipient !== 'string' || !/^[^|\n]{1,128}$/u.test(recipient)) throw new TypeError('bad size, life or recipient')
    Object.assign(this, { size, lifeMs, recipient }); this.#end = performance.now() + lifeMs
  }
  /** Radius of a sphere with one unit of volume per byte. */
  get radius() { return Math.cbrt(3 * this.size / (4 * Math.PI)) }
  get alive() {
    const now = Date.now()
    if (now < this.born - 1000 || now >= this.born + this.lifeMs || performance.now() >= this.#end) this.#seed = null
    return this.#seed !== null
  }
  end() { this.#seed = null }
  #key(i) {
    if (!this.alive) throw new Rejected('the planet is gone')
    return hmac(this.#seed, concat(te.encode(LABEL + '|storage|'), this.id, be64(i)))
  }
  /** Encrypt once. @param {Blob|Uint8Array} data @returns {Promise<Blob>} */
  async pack(data) {
    const blob = asBlob(data), out = [te.encode(STORMAGIC), this.id]
    if (blob.size > this.size) throw new OsfError('the planet is too small for this data')
    if (this.#loaded) throw new OsfError('the planet is already loaded')
    this.#loaded = true
    const n = Math.max(1, Math.ceil(blob.size / PIECE))
    for (let i = 0; i < n; i++)
      out.push(await seal(await this.#key(i), new Uint8Array(12), new Uint8Array(await blob.slice(i * PIECE, (i + 1) * PIECE).arrayBuffer()), pieceAad(this.id, i, i === n - 1)))
    return new Blob(out)
  }
  /** Encrypted text that load() accepts until the life ends. Delete every copy to end the planet early. */
  async save(key) {
    if (!this.alive) throw new Rejected('the planet is gone')
    // two copies could be loaded with different data under the same keys
    if (!this.#loaded) throw new OsfError('load the planet with pack() before saving it')
    return encrypt(key, JSON.stringify([this.size, this.lifeMs, this.recipient, this.born, toHex(this.id), toHex(this.#seed), true]), 'storage-planet')
  }
  /** Read what save(), here or in another language, has written. */
  static async load(key, text) {
    const [size, lifeMs, recipient, born, id, seed] = JSON.parse(await decryptText(key, text, 'storage-planet'))
    const p = new StoragePlanet(size, lifeMs, recipient)
    Object.assign(p, { born, id: fromHex(id) }); p.#seed = fromHex(seed); p.#loaded = true; p.#end = performance.now() + born + lifeMs - Date.now()
    if (!p.alive) throw new Rejected('the planet is gone')
    return p
  }
  meeting(key, me, opt) { return Meeting.accept(key, me, this.recipient, [STORAGE], opt) }
  /** The recipient asked for a piece in meeting m: give its key. Ends the meeting when the planet is gone. */
  async answer(m, msg) {
    const q = await m.hear(msg)
    if (m.act !== STORAGE || m.peer !== this.recipient || toHex(m.data) !== toHex(this.id) || q.length !== 8) { m.end(); throw new Rejected('malformed') }
    return this.alive ? m.say(await this.#key(index(q))) : m.finish()
  }
}

/** The recipient's side: reads a packed file, one meeting per viewing. */
/** Storage one owner has. Planets take part of it and give it back when they end. */
export class Space {
  #planets = []
  /** @param {number} capacity in bytes */
  constructor(capacity) { if (!Number.isSafeInteger(capacity) || capacity < 0) throw new TypeError('capacity must be a whole number'); this.capacity = capacity }
  get free() { this.#planets = this.#planets.filter(p => p.alive); return this.#planets.reduce((n, p) => n - p.size, this.capacity) }
  create(size, lifeMs, recipient) {
    const p = new StoragePlanet(size, lifeMs, recipient)
    if (size > this.free) throw new OsfError('not enough space left')
    this.#planets.push(p)
    return p
  }
}
export class Visitor {
  #f
  constructor(blob, id) { this.#f = blob; this.id = id; this.pieces = Math.max(1, Math.ceil((blob.size - 24) / (PIECE + 16))) }
  static async open(blob) {
    const h = new Uint8Array(await blob.slice(0, 24).arrayBuffer())
    if (h.length !== 24 || toHex(h.subarray(0, 8)) !== toHex(te.encode(STORMAGIC))) throw new Rejected('not a storage planet')
    return new Visitor(blob, h.slice(8))
  }
  meeting(key, me, owner, opt) { return Meeting.request(key, me, owner, STORAGE, this.id, opt) }
  ask(m, i) { return m.say(be64(i)) }
  async read(m, i, reply) {
    const k = await m.hear(reply), at = 24 + i * (PIECE + 16)
    if (k.length !== 32) throw new Rejected('the planet is gone')
    const ct = new Uint8Array(await this.#f.slice(at, at + PIECE + 16).arrayBuffer())
    return unseal(k, new Uint8Array(12), ct, pieceAad(this.id, i, i === this.pieces - 1), 'wrong key, altered or truncated file')
  }
}
