import crypto from 'crypto'
import { createVerifiableCredentialJwt } from 'did-jwt-vc'
import type { Document } from './types.js'
import type { KeyPair } from './crypto.js'
import { registerDID } from './chain.js'

const MINIMUM_AGE = 18

function calculateAge(birthDate: string): number {
  const birth = new Date(birthDate)
  const today = new Date()
  let age = today.getFullYear() - birth.getFullYear()
  const monthDiff = today.getMonth() - birth.getMonth()
  if (monthDiff < 0 || (monthDiff === 0 && today.getDate() < birth.getDate())) {
    age--
  }
  return age
}

export async function issueCredential(
  document: Document,
  userDid: string,
  yaidKeyPair: KeyPair
): Promise<string> {
  const age = calculateAge(document.birthDate)

  console.log(`\n[ISSUER] Documento recebido: ${document.name} | CPF: ${document.cpf} | Nacionalidade: ${document.nationality}`)
  console.log(`[ISSUER] Data de nascimento: ${document.birthDate} → idade calculada: ${age} anos`)
  console.log(`[ISSUER] Validação de maioridade: ${age >= MINIMUM_AGE ? '✓ APROVADO' : '✗ REPROVADO'}`)

  console.log(`\n[ISSUER] Registrando DID na chain: ${userDid}`)
  const txHash = await registerDID(userDid)
  console.log(`[ISSUER] DID registrado com sucesso. Tx: ${txHash}`)

  const vcPayload = {
    sub: userDid,
    nbf: Math.floor(Date.now() / 1000),
    vc: {
      '@context': ['https://www.w3.org/2018/credentials/v1'],
      type: ['VerifiableCredential'],
      id: `urn:uuid:${crypto.randomUUID()}`,
      credentialSubject: {
        personhood: true,
        ageOver18: age >= MINIMUM_AGE,
      },
    },
  }

  const issuer = { did: yaidKeyPair.did, signer: yaidKeyPair.signer }
  const vcJwt = await createVerifiableCredentialJwt(vcPayload, issuer)

  console.log(`[ISSUER] VC emitida para ${userDid}`)
  console.log(`[ISSUER] ageOver18 = ${age >= MINIMUM_AGE}`)

  return vcJwt
}
