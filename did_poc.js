import crypto from "crypto"
import elliptic from "elliptic"
import { ES256KSigner, hexToBytes } from 'did-jwt'
import { createVerifiableCredentialJwt, createVerifiablePresentationJwt, verifyCredential, verifyPresentation } from 'did-jwt-vc'
import { Resolver } from 'did-resolver'

const ec = new elliptic.ec('secp256k1'); // Instancia da curva eliptica y2 = x3 + 7

// USER

const user_key = crypto.randomBytes(32).toString("hex") // Já é a chave privada
const user_prv = ec.keyFromPrivate(user_key, 'hex'); // Cria o objeto da chave privada, que permite operacoes criptograficas
const user_pub = user_prv.getPublic(); // deriva a chave privada para achar o objeto da chave publica
const user_did = "did:yaid:user:".concat(user_prv.getPublic("hex")) // Gera o did
const user_signer = ES256KSigner(hexToBytes(user_key)) // assinador do usuario

console.log("------------------- DEFINICAO DAS CHAVES E DID DO USER -------------------")
console.log("key -> " + user_key)
console.log("pub -> " + user_prv.getPublic("hex"))
console.log("did -> " + user_did)
console.log("------------------------------------------------------------------\n\n")

// YAID

const yaid_key = crypto.randomBytes(32).toString("hex")
const yaid_prv = ec.keyFromPrivate(yaid_key, 'hex'); 
const yaid_pub = yaid_prv.getPublic(); 
const yaid_did = "did:yaid:".concat(yaid_prv.getPublic("hex")) 
const yaid_signer = ES256KSigner(hexToBytes(yaid_key)) 

console.log("------------------- DEFINICAO DAS CHAVES E DID DO YAID -------------------")
console.log("key -> " + yaid_key)
console.log("pub -> " + yaid_prv.getPublic("hex"))
console.log("did -> " + yaid_did)
console.log("------------------------------------------------------------------\n\n")


const vcPayload = {
  sub: user_did,
  nbf: Math.floor(Date.now() / 1000),
  vc: {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    type: ['VerifiableCredential'],
    id: `urn:uuid:${crypto.randomUUID()}`,
    credentialSubject: {
        personhood: true,
        ageOver18:  true
    }
  }
}

const yaid_issuer = {
    did: yaid_did,
    signer: yaid_signer
}

const vcJwt = await createVerifiableCredentialJwt(vcPayload, yaid_issuer)

console.log("------------------- VC DO USUARIO, APOS A VALIDACAO DO ID -------------------")
console.log("jwt-VC -> " + vcJwt)
console.log("-----------------------------------------------------------------------------\n\n")

// RETORNA VC PARA O USER

const vpPayload = {
  vp: {
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    type: ['VerifiablePresentation'],
    verifiableCredential: [vcJwt],
    foo: "bar"
  }
}

const user_issuer = {
    did: user_did,
    signer: user_signer
}

const vpJwt = await createVerifiablePresentationJwt(vpPayload, user_issuer)

console.log("------------------- VP DO USUARIO, PARA APRESENTACAO -------------------")
console.log("jwt-VP -> " + vpJwt)
console.log("-----------------------------------------------------------------------------\n\n")

// VERIFIER

// Holder's DID Document
const user_did_document = {
  id: user_did,
  verificationMethod: [{
    id: `${user_did}#k1`,
    type: 'EcdsaSecp256k1VerificationKey2019',
    controller: user_did,
    publicKeyHex: user_prv.getPublic("hex")
  }],
  authentication:  [`${user_did}#k1`],
  assertionMethod: [`${user_did}#k1`]
}

// Issuer's DID Document
const yaid_did_document = {
  id: yaid_did,
  verificationMethod: [{
    id: `${yaid_did}#k1`,
    type: 'EcdsaSecp256k1VerificationKey2019',
    controller: yaid_did,
    publicKeyHex: yaid_prv.getPublic("hex")
  }],
  authentication:  [`${yaid_did}#k1`],
  assertionMethod: [`${yaid_did}#k1`]
}

// Lookup table: DID string -> DID Document
const did_documents = {
  [user_did]: user_did_document,
  [yaid_did]: yaid_did_document
}

const resolver = new Resolver({
  yaid: async (did) => ({
    didResolutionMetadata: {},
    didDocumentMetadata: {},
    didDocument: did_documents[did] ?? null
  })
})

const TRUSTED_ISSUERS = new Set([yaid_did])

const verifiedVP = await verifyPresentation(vpJwt, resolver)
const innerVcJwt = verifiedVP.payload.vp.verifiableCredential[0]
const verifiedVC = await verifyCredential(innerVcJwt, resolver)

if (verifiedVC.payload.sub !== verifiedVP.issuer) {
  throw new Error('Holder binding failed: VC subject does not match VP issuer')
}
if (!TRUSTED_ISSUERS.has(verifiedVC.issuer)) {
  throw new Error(`Untrusted VC issuer: ${verifiedVC.issuer}`)
}

console.log("------------------- VERIFICACAO DA VP/VC -------------------")
console.log("VP issuer (holder) -> " + verifiedVP.issuer)
console.log("VC issuer (yaid)   -> " + verifiedVC.issuer)
console.log("VC subject         -> " + verifiedVC.payload.sub)
console.log("claims             -> " + JSON.stringify(verifiedVC.payload.vc.credentialSubject))
console.log("------------------------------------------------------------\n")