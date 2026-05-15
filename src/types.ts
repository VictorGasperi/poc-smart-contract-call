export interface Document {
  name: string
  cpf: string
  birthDate: string // YYYY-MM-DD
  nationality: string
}

export interface VerificationResult {
  valid: boolean
  holderDid: string
  issuerDid: string
  ageOver18: boolean
  reason?: string
}
