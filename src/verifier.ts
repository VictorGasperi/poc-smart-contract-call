import { verifyCredential, verifyPresentation } from 'did-jwt-vc'
import type { Resolver } from 'did-resolver'
import { isDIDActive } from './chain.js'
import type { VerificationResult } from './types.js'

export async function verify(
  vpJwt: string,
  trustedIssuers: Set<string>,
  resolver: Resolver
): Promise<VerificationResult> {
  console.log('\n[VERIFIER] Iniciando verificação...')

  // 1. Verificar assinatura da VP → prova que o user assinou
  const verifiedVP = await verifyPresentation(vpJwt, resolver)
  const holderDid = verifiedVP.issuer
  console.log(`[VERIFIER] ✓ Assinatura da VP válida. Holder: ${holderDid}`)

  // 2. Extrair e verificar a VC embutida
  const vcJwts = verifiedVP.payload.vp['verifiableCredential'] as string[] | undefined
  const innerVcJwt = vcJwts?.[0]
  if (!innerVcJwt) {
    return { valid: false, holderDid, issuerDid: '', ageOver18: false, reason: 'VP sem VC embutida' }
  }

  const verifiedVC = await verifyCredential(innerVcJwt, resolver)
  const issuerDid = verifiedVC.issuer
  console.log(`[VERIFIER] ✓ Assinatura da VC válida. Issuer: ${issuerDid}`)

  // 3. Holder binding: sujeito da VC deve ser o mesmo que assinou a VP
  if (verifiedVC.payload.sub !== holderDid) {
    return { valid: false, holderDid, issuerDid, ageOver18: false, reason: 'Holder binding falhou: sujeito da VC ≠ issuer da VP' }
  }
  console.log(`[VERIFIER] ✓ Holder binding OK (VC.sub == VP.issuer)`)

  // 4. Verificar se o issuer da VC é confiável
  if (!trustedIssuers.has(issuerDid)) {
    return { valid: false, holderDid, issuerDid, ageOver18: false, reason: `Issuer não confiável: ${issuerDid}` }
  }
  console.log(`[VERIFIER] ✓ Issuer confiável`)

  // 5. Verificar se o DID do holder está ativo na chain
  const didActive = await isDIDActive(holderDid)
  console.log(`[VERIFIER] ${didActive ? '✓' : '✗'} DID ativo na chain: ${didActive}`)

  if (!didActive) {
    return { valid: false, holderDid, issuerDid, ageOver18: false, reason: 'DID não registrado na chain' }
  }

  // 6. Recuperar ageOver18 da VC
  const claims = verifiedVC.payload.vc?.['credentialSubject'] as Record<string, unknown> | undefined
  const ageOver18 = (claims?.['ageOver18'] as boolean | undefined) ?? false

  console.log(`[VERIFIER] ✓ ageOver18 = ${ageOver18}`)

  return { valid: true, holderDid, issuerDid, ageOver18 }
}
