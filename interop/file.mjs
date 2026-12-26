// One side of files.py: file.mjs enc|dec KEY SOURCE TARGET
import { readFileSync, writeFileSync } from 'node:fs'
import * as osf from '../js/osf.js'

const [role, key, source, target] = process.argv.slice(2)
const out = await (role === 'enc' ? osf.encryptFile : osf.decryptFile)(key, new Blob([readFileSync(source)]))
writeFileSync(target, new Uint8Array(await out.arrayBuffer()))
