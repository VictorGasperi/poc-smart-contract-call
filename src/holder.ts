import { createVerifiablePresentationJwt } from 'did-jwt-vc'
import type { KeyPair } from './crypto.js'

export async function createPresentation(vcJwt: string, userKeyPair: KeyPair): Promise<string> {
  const vpPayload = {
    vp: {
      '@context': ['https://www.w3.org/2018/credentials/v1'],
      type: ['VerifiablePresentation'],
      verifiableCredential: [vcJwt],
    },
  }

  const holder = { did: userKeyPair.did, signer: userKeyPair.signer }
  const vpJwt = await createVerifiablePresentationJwt(vpPayload, holder)

  console.log(`\n[HOLDER] VP criada e assinada por ${userKeyPair.did}`)

  return vpJwt
}
