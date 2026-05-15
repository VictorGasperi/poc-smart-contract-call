import { Resolver } from 'did-resolver'
import type { DIDDocument, DIDResolutionResult } from 'did-resolver'

// The DID embeds the public key as the last colon-separated segment:
//   did:yaid:<pubkeyHex>         (issuer)
//   did:yaid:user:<pubkeyHex>    (user)
function pubkeyFromDid(did: string): string {
  const parts = did.split(':')
  return parts[parts.length - 1] ?? ''
}

function buildDidDocument(did: string): DIDDocument {
  const publicKeyHex = pubkeyFromDid(did)
  return {
    id: did,
    verificationMethod: [
      {
        id: `${did}#k1`,
        type: 'EcdsaSecp256k1VerificationKey2019',
        controller: did,
        publicKeyHex,
      },
    ],
    authentication: [`${did}#k1`],
    assertionMethod: [`${did}#k1`],
  }
}

export function buildResolver(): Resolver {
  return new Resolver({
    yaid: async (did): Promise<DIDResolutionResult> => ({
      didResolutionMetadata: { contentType: 'application/did+ld+json' },
      didDocumentMetadata: {},
      didDocument: buildDidDocument(did),
    }),
  })
}
