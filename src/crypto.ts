import crypto from 'crypto'
import elliptic from 'elliptic'
import { ES256KSigner, hexToBytes } from 'did-jwt'

const ec = new elliptic.ec('secp256k1')

export interface KeyPair {
  privateKeyHex: string
  publicKeyHex: string
  did: string
  signer: ReturnType<typeof ES256KSigner>
}

export function generateUserKeyPair(): KeyPair {
  const privateKeyHex = crypto.randomBytes(32).toString('hex')
  return buildKeyPair(privateKeyHex, 'user')
}

export function yaidKeyPairFromPrivate(rawKey: string): KeyPair {
  const privateKeyHex = rawKey.replace('0x', '')
  return buildKeyPair(privateKeyHex, 'yaid')
}

function buildKeyPair(privateKeyHex: string, role: 'user' | 'yaid'): KeyPair {
  const keyObj = ec.keyFromPrivate(privateKeyHex, 'hex')
  const publicKeyHex = keyObj.getPublic('hex')
  const did =
    role === 'user'
      ? `did:yaid:user:${publicKeyHex}`
      : `did:yaid:${publicKeyHex}`
  const signer = ES256KSigner(hexToBytes(privateKeyHex))
  return { privateKeyHex, publicKeyHex, did, signer }
}
