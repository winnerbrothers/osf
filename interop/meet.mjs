import { createInterface } from 'node:readline'
import * as osf from '../js/osf.js'
const [, , role, key, me, peer] = process.argv, ask = role === 'request', txt = b => new TextDecoder().decode(b)
const it = createInterface({ input: process.stdin })[Symbol.asyncIterator]()
const rd = async () => osf.fromHex((await it.next()).value.trim()), out = b => process.stdout.write(osf.toHex(b) + '\n')
const need = c => { if (!c) { console.error('failed'); process.exit(1) } }
const m = ask ? osf.Meeting.request(key, me, peer, '열기', '문 1') : osf.Meeting.accept(key, me, peer, ['열기'])
if (ask) out(await m.start())
while (!m.ready) { const r = await m.step(await rd()); if (r) out(r) }
if (ask) { out(await m.say('하나')); need(txt(await m.hear(await rd())) === '둘'); need(txt(await m.hear(await rd())) === '완료') }
else { need(m.act === '열기' && txt(m.data) === '문 1'); need(txt(await m.hear(await rd())) === '하나'); out(await m.say('둘')); out(await m.finish('완료')) }
need(!m.alive)
console.error('ok ' + m.planets.join()); process.exitCode = 0; process.stdin.destroy()
