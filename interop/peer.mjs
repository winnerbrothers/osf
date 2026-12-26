import { createInterface } from 'node:readline'
import * as osf from '../js/osf.js'
const [, , role, key, me, peer] = process.argv
const it = createInterface({ input: process.stdin })[Symbol.asyncIterator]()
const rd = async () => osf.fromHex((await it.next()).value.trim()), out = b => process.stdout.write(osf.toHex(b) + '\n')
const l = osf.Link[role](key, me, peer)
if (role === 'connect') out(await l.hello())
while (!l.channel) { const m = await l.step(await rd()); if (m) out(m) }
for (let i = 0; i < 5; i++) { out(await l.channel.seal(`${me}:${i}`)); if (new TextDecoder().decode(await l.channel.open(await rd())) !== `${peer}:${i}`) process.exit(1) }
console.error('ok ' + l.channel.session); process.exit(0)
