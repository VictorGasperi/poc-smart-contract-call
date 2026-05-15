import 'dotenv/config'
import { ethers } from 'ethers'
import YaidModule from '../YaidModule.json' with { type: 'json' }

const provider = new ethers.JsonRpcProvider(process.env['HARDHAT_RPC_ENDPOINT']!)
const wallet = new ethers.Wallet(process.env['YAID_WALLET_PRIVATE_KEY']!, provider)
const registry = new ethers.Contract(
  process.env['CONTRACT_ADDRESS']!,
  YaidModule.abi,
  wallet
)

export function didToBytes32(did: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(did))
}

export async function registerDID(did: string): Promise<string> {
  const hash = didToBytes32(did)
  const tx = await registry.getFunction('registerDID')(hash) as ethers.ContractTransactionResponse
  await tx.wait()
  return tx.hash
}

export async function isDIDActive(did: string): Promise<boolean> {
  const hash = didToBytes32(did)
  return registry.getFunction('activeDIDs')(hash) as Promise<boolean>
}
