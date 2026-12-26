import { readFileSync } from 'node:fs'
import * as osf from '../js/osf.js'
const d = JSON.parse(readFileSync(process.argv[2]))
let out = ''
for (const [f, s] of d.cases) {
  let r
  try {
    r = f === 'verify' ? await osf.verify(d.key, 'x', s) : !!await (f === 'decrypt' ? osf.decrypt(d.key, s) : f === 'key' ? osf.Key.parse(s) : osf.PlanetToken.parse(s))
  } catch (e) { if (!(e instanceof osf.OsfError)) throw e; r = false }
  out += r ? '1' : '0'
}
console.log(out)
