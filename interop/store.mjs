import { createInterface } from 'node:readline'
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import * as osf from '../js/osf.js'
const [, , role, key, path] = process.argv, own = role === 'own', h = createHash('sha256')
const it = createInterface({ input: process.stdin })[Symbol.asyncIterator]()
const rd = async () => osf.fromHex((await it.next()).value.trim()), out = b => process.stdout.write(osf.toHex(b) + '\n')
let p, v, m
if (own) {
  const data = randomBytes(2_500_000); h.update(data)
  p = new osf.StoragePlanet(data.length, 60_000, 'ET')
  writeFileSync(path, new Uint8Array(await (await p.pack(new Uint8Array(data))).arrayBuffer()))
  m = p.meeting(key, '이순신')
} else {
  v = await osf.Visitor.open(new Blob([readFileSync(path)]))
  m = v.meeting(key, 'ET', '이순신'); out(await m.start())
}
while (!m.ready) { const r = await m.step(await rd()); if (r) out(r) }
if (own) for (let i = 0; i < 3; i++) out(await p.answer(m, await rd()))
else for (let i = 0; i < v.pieces; i++) { out(await v.ask(m, i)); h.update(await v.read(m, i, await rd())) }
console.error('ok ' + h.digest('hex')); process.stdin.destroy()
