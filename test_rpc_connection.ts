import 'dotenv/config'
import { ethers } from "ethers"
import YaidRegistry from './YaidModule.json' with { type: 'json'}

// 1. Conecta ao nó Ethereum
const provider = new ethers.JsonRpcProvider(process.env.HARDHAT_RPC_ENDPOINT as string)

// 2. Wallet do YaID — quem vai assinar e pagar o gas
const wallet = new ethers.Wallet(process.env.YAID_WALLET_PRIVATE_KEY as string, provider)
// essa é a mesma carteira que fez o deploy — o issuer do contrato

// 3. Instância do contrato
const registry = new ethers.Contract(
  process.env.CONTRACT_ADDRESS as string,  // endereço do contrato deployado
  YaidRegistry.abi,              // o mapa das funções
  wallet                         // quem assina as transações
)

let issuer = await registry.getFunction("issuer")()
console.log("Issuer: ", issuer.toString())


// const tx = await registry.getFunction("incBy")(5)
// await tx.wait()
// console.log('Increased by 5! tx hash -> ' + tx.hash)

// x = await registry.getFunction("x")()
// console.log("x value third: ", x.toString())