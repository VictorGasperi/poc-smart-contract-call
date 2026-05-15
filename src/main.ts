import 'dotenv/config'
import { createWriteStream } from 'fs'
import { generateUserKeyPair, yaidKeyPairFromPrivate } from './crypto.js'

// ─── Intercepta console.log para gravar em output.txt ───────────────────────

const outStream = createWriteStream('output.txt')
const _log = console.log.bind(console)
console.log = (...args: unknown[]) => {
  const line = args.map(String).join(' ')
  _log(...args)
  outStream.write(line + '\n')
}

import { issueCredential } from './issuer.js'
import { createPresentation } from './holder.js'
import { verify } from './verifier.js'
import { buildResolver } from './resolver.js'
import type { Document } from './types.js'

// ─── Chaves e DIDs ────────────────────────────────────────────────────────────

const yaidKeyPair = yaidKeyPairFromPrivate(process.env['YAID_WALLET_PRIVATE_KEY']!)
const userKeyPair = generateUserKeyPair()

console.log('═══════════════════════════ SETUP ═══════════════════════════')
console.log(`YAID DID : ${yaidKeyPair.did}`)
console.log(`USER DID : ${userKeyPair.did}`)

// ─── Documento recebido pelo Issuer ──────────────────────────────────────────

const document: Document = {
  name: 'João da Silva',
  cpf: '123.456.789-00',
  birthDate: '2015-05-10',
  nationality: 'Brasileira'
}

// ─── Fluxo do Issuer: validar documento, registrar DID, emitir VC ────────────

console.log('\n═══════════════════════════ ISSUER ═══════════════════════════')
const vcJwt = await issueCredential(document, userKeyPair.did, yaidKeyPair)
console.log('\n── JWT da VC ──')
console.log(vcJwt)

// ─── Fluxo do Holder: montar VP assinada ─────────────────────────────────────

console.log('\n═══════════════════════════ HOLDER ═══════════════════════════')
const vpJwt = await createPresentation(vcJwt, userKeyPair)
console.log('\n── JWT da VP (cole em jwt.io para decodificar) ──')
console.log(vpJwt)

// ─── Fluxo do Verifier ───────────────────────────────────────────────────────

console.log('\n═══════════════════════════ VERIFIER ═════════════════════════')
const resolver = buildResolver()
const TRUSTED_ISSUERS = new Set([yaidKeyPair.did])

const result = await verify(vpJwt, TRUSTED_ISSUERS, resolver)

// ─── Resultado final ─────────────────────────────────────────────────────────

console.log('\n═══════════════════════════ RESULTADO ════════════════════════')
console.log(`Válido     : ${result.valid}`)
console.log(`Holder DID : ${result.holderDid}`)
console.log(`Issuer DID : ${result.issuerDid}`)
console.log(`ageOver18  : ${result.ageOver18}`)
if (result.reason !== undefined) {
  console.log(`Motivo     : ${result.reason}`)
}

outStream.end()
console.log = _log
_log('\n[output salvo em output.txt]')
