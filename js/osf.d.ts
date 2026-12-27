/** Types for osf.js (github.com/winnerbrothers/osf). */
type Data = string | Uint8Array
export class OsfError extends Error {}
export class InvalidKey extends OsfError {}
/** Data failed authentication, was altered, expired or replayed. */
export class Rejected extends OsfError { get reason(): string }
export class AlreadyEnrolled extends OsfError {}
export class ServerNotAuthentic extends OsfError {}
export interface PlanetPosition { lon: bigint; lat: bigint; az: bigint; wh: bigint; wv: bigint }
export class Key {
  readonly t0: number
  static parse(text: string | Key): Promise<Key>
  static fromSeed(t0: number, seed: Uint8Array): Promise<Key>
  static load(name: string): Promise<Key | null>
  static forget(name: string): Promise<void>
  save(name: string): Promise<void>
  mac(msg: Data): Promise<Uint8Array>
  fingerprint(): Promise<string>
  state(t: number): Promise<string>
  stateKey(t: number): Promise<Uint8Array>
  planet(dev?: string): Promise<PlanetPosition>
}
export function newKey(): string
export function toHex(b: Uint8Array): string
export function fromHex(s: string): Uint8Array
export function tag(key: string | Key, t: number, nonce: string, domain?: string, aad?: string): Promise<string>
export function verifyTag(key: string | Key, t: number, nonce: string, candidate: unknown, domain?: string, aad?: string): Promise<boolean>
export function sign(key: string | Key, data: Data, purpose?: string, now?: number): Promise<string>
export function verify(key: string | Key, data: Data, token: unknown, opt?: { purpose?: string; maxAgeMs?: number | null; now?: number }): Promise<boolean>
export function encrypt(key: string | Key, data: Data, aad?: Data): Promise<string>
export function decrypt(key: string | Key, box: string, aad?: Data): Promise<Uint8Array>
export function decryptText(key: string | Key, box: string, aad?: Data): Promise<string>
/** Files of any size. In Node.js: `await openAsBlob(path)` from node:fs. */
export function encryptFile(key: string | Key, file: Blob | Uint8Array): Promise<Blob>
export function decryptFile(key: string | Key, file: Blob | Uint8Array): Promise<Blob>
export function lockKey(keyText: string, password: string): Promise<string>
export function unlockKey(locked: string, password: string): Promise<string>

export interface LoginStart { user: string; nonce: string }
export interface LoginChallenge { id: string; nonce: string; time: number; proof: string }
export interface LoginAnswer { id: string; time: number; tag: string }
export class LoginClient {
  /** site: the address this program is connected to, e.g. location.origin. login() uses the origin of its URL. */
  constructor(user: string, key: string | Key, opt?: { site?: string })
  start(): LoginStart
  answer(h: LoginChallenge, site?: string): Promise<LoginAnswer>
  login(challengeUrl: string, loginUrl: string, init?: RequestInit): Promise<unknown>
}
export interface Store {
  put(kind: string, id: string, val: string, ttlMs?: number | null, grp?: string): Promise<void>
  add(kind: string, id: string, val: string, ttlMs?: number | null, grp?: string): Promise<boolean>
  get(kind: string, id: string): Promise<string | null>
  take(kind: string, id: string): Promise<string | null>
  delete(kind: string, id: string): Promise<boolean>
  deleteGroup(kind: string, grp: string): Promise<number>
  purge(): Promise<void>
}
export class MemoryStore implements Store {
  put(kind: string, id: string, val: string, ttlMs?: number | null, grp?: string): Promise<void>
  add(kind: string, id: string, val: string, ttlMs?: number | null, grp?: string): Promise<boolean>
  get(kind: string, id: string): Promise<string | null>
  take(kind: string, id: string): Promise<string | null>
  delete(kind: string, id: string): Promise<boolean>
  deleteGroup(kind: string, grp: string): Promise<number>
  purge(): Promise<void>
}
export class LoginServer {
  /** site: the address users connect to, e.g. 'https://example.com'. Without it a real-time relay can take over a login. */
  constructor(master: string | Key, store?: Store, opt?: { deltaMs?: number; sessionTtlMs?: number; site?: string })
  enroll(user: string, keyText?: string): Promise<string>
  isEnrolled(user: string): Promise<boolean>
  /** New key for an existing user in one step; ends all sessions. Ask for a login with the old key first. */
  replaceKey(user: string, keyText?: string): Promise<string>
  remove(user: string): Promise<void>
  /** Our side of a meeting with this user. The user's side is Meeting.request(key, user, site, act). */
  meet(user: unknown, acts?: Iterable<string>, opt?: MeetingOptions): Promise<Meeting>
  /** Ready, alive, and the user's key has not been replaced since. Check it before carrying out an act. */
  holds(m: Meeting): Promise<boolean>
  /** Session token for a meeting with the act "login". */
  session(m: Meeting): Promise<string | null>
  challenge(user: unknown, clientNonce: unknown): Promise<LoginChallenge>
  login(a: unknown): Promise<string | null>
  whoami(token: unknown): Promise<string | null>
  logout(token: string): Promise<boolean>
  logoutEverywhere(user: string): Promise<number>
}
export function canonicalTx(v: unknown): string
export function signTx(key: string | Key, tx: unknown): Promise<string>
export class TxVerifier {
  constructor(store?: Store, maxAgeMs?: number)
  accept(key: string | Key, tx: unknown, token: string): Promise<boolean>
}
export class PlanetToken {
  readonly addr: string
  readonly t1: number
  readonly lon: bigint; readonly lat: bigint; readonly az: bigint; readonly wh: bigint; readonly wv: bigint
  static create(key: Key, dev: string, t1: number): Promise<PlanetToken>
  static parse(s: string): Promise<PlanetToken>
  at(t: number): [bigint, bigint, bigint]
  predict(t: number): Promise<string>
  info(): string
}
export class Channel {
  readonly session: string
  readonly deltaMs: number
  readonly expires: number
  time(): number
  seal(data: Data, type?: number): Promise<Uint8Array>
  open(frame: Uint8Array): Promise<Uint8Array>
  openTyped(frame: Uint8Array): Promise<{ type: number; data: Uint8Array }>
  close(): void
}
export interface LinkOptions { deltaMs?: number; activeMs?: number; maxRttMs?: number | null }
export class Link {
  static connect(key: string | Key, me: string, peer: string, opt?: LinkOptions): Link
  static accept(key: string | Key, me: string, peer: string, opt?: LinkOptions): Link
  readonly channel: Channel | null
  readonly rttMs: number | null
  /** Addresses of the two planets, once the handshake is complete. */
  readonly planets: [string, string] | null
  hello(): Promise<Uint8Array>
  step(msg: Uint8Array): Promise<Uint8Array | null>
}
export interface MeetingOptions extends LinkOptions { /** End when the peer is silent this long; null: never. Default 60000. */ idleMs?: number | null }
/** Two planets made for one act, gone when the act is done. */
export class Meeting {
  static request(key: string | Key, me: string, peer: string, act: string, data?: Data, opt?: MeetingOptions): Meeting
  static accept(key: string | Key, me: string, peer: string, allowed: Iterable<string>, opt?: MeetingOptions): Meeting
  readonly act: string | null
  readonly data: Uint8Array
  /** Who the other side is; proved when `ready`. */
  readonly peer: string
  readonly ready: boolean
  readonly alive: boolean
  readonly planets: [string, string] | null
  /** For the program that uses it. */
  note: unknown
  start(): Promise<Uint8Array>
  step(msg: Uint8Array): Promise<Uint8Array | null>
  say(data: Data): Promise<Uint8Array>
  hear(msg: Uint8Array): Promise<Uint8Array>
  finish(data?: Data): Promise<Uint8Array>
  end(): void
}
/** Data with a limited life. The owner keeps this object; the packed file may be copied anywhere. */
export class StoragePlanet {
  constructor(size: number, lifeMs: number, recipient: string)
  readonly id: Uint8Array
  readonly size: number
  readonly lifeMs: number
  readonly recipient: string
  readonly born: number
  readonly radius: number
  readonly alive: boolean
  pack(data: Blob | Uint8Array): Promise<Blob>
  meeting(key: string | Key, me: string, opt?: MeetingOptions): Meeting
  answer(m: Meeting, msg: Uint8Array): Promise<Uint8Array>
  save(key: string | Key): Promise<string>
  static load(key: string | Key, text: string): Promise<StoragePlanet>
  end(): void
}
export class Space {
  constructor(capacity: number)
  readonly capacity: number
  readonly free: number
  create(size: number, lifeMs: number, recipient: string): StoragePlanet
}
export class Visitor {
  static open(file: Blob): Promise<Visitor>
  readonly id: Uint8Array
  readonly pieces: number
  meeting(key: string | Key, me: string, owner: string, opt?: MeetingOptions): Meeting
  ask(m: Meeting, i: number): Promise<Uint8Array>
  read(m: Meeting, i: number, reply: Uint8Array): Promise<Uint8Array>
}
