import * as osf from '../js/osf.js'
const [f, ...a] = JSON.parse(process.argv[2])
const F = { encrypt: osf.encrypt, decrypt: osf.decryptText, sign: osf.sign, verify: osf.verify, lock: osf.lockKey, unlock: osf.unlockKey,
  answer: async (user, k, n, h) => {          // fixed client nonce (test only)
    const real = crypto.getRandomValues.bind(crypto), c = new osf.LoginClient(user, k, { site: 'https://example.com' })
    Object.defineProperty(crypto, 'getRandomValues', { value: b => { b.set(osf.fromHex(n)); return b }, configurable: true }); c.start()
    Object.defineProperty(crypto, 'getRandomValues', { value: real }); return c.answer(h) } }
process.stdout.write(JSON.stringify(await F[f](...a)))
