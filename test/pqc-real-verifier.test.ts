import { ethers } from 'hardhat'
import { expect } from 'chai'
import { execFileSync } from 'child_process'
import { readFileSync } from 'fs'
import { join } from 'path'
import { ContractReceipt } from 'ethers'
import { hexlify, keccak256, parseEther } from 'ethers/lib/utils'
import { toHex } from 'hardhat/internal/util/bigint'
import { JsonRpcProvider } from '@ethersproject/providers'

import {
  EntryPoint,
  MlDsa65PrecompileVerifier,
  MlDsa65PrecompileVerifier__factory,
  PqcAccount,
  PqcAccountFactory__factory,
  PqcAccount__factory,
  TestMlDsa65Precompile__factory,
  ZKNOX_dilithium65,
  ZKNOX_dilithium65__factory
} from '../typechain'
import { deployEntryPoint } from './testutils'
import { fillUserOpDefaults, packUserOp } from './UserOp'

// Real ML-DSA-65 end to end: keys and signatures from @noble/post-quantum (FIPS 204),
// verified on-chain by the vendored ZKNox verifier, and through the EIP-8355
// precompile adapter (against a ZKNox-backed stand-in for the precompile).

const MAGIC = '0x' + ZKNOX_dilithium65__factory.createInterface().getSighash('verify(bytes,bytes32,bytes)').slice(2)
const FAIL = '0xffffffff'
const F1600_HELPER = '0x00000000000000000000000000000000000f1600'

interface MlDsaKey { publicKey: string, secretKey: string, zknoxKeyBlob: string }

function cli (...args: string[]): any {
  const out = execFileSync('node', [join(__dirname, '../scripts/pqc/mldsa65-cli.mjs'), ...args], { maxBuffer: 1 << 24 })
  return JSON.parse(out.toString())
}
const keygen = (seedByte: number): MlDsaKey => cli('keygen', hexlify(new Uint8Array(32).fill(seedByte)))
const sign = (key: MlDsaKey, msg: string, ctx?: string): string =>
  cli('sign', key.secretKey, msg, ...(ctx != null ? [ctx] : [])).signature

describe('PqcAccount with real ML-DSA-65', function () {
  this.timeout(120000)
  const ethersSigner = ethers.provider.getSigner()
  const provider = ethersSigner.provider as JsonRpcProvider
  let entryPoint: EntryPoint
  let zknox: ZKNOX_dilithium65
  let precompileVerifier: MlDsa65PrecompileVerifier
  let key: MlDsaKey
  let otherKey: MlDsaKey

  before(async () => {
    const helperCode = '0x' + readFileSync(join(__dirname, 'fixtures/f1600_170.hex'), 'utf8').trim().replace(/^0x/, '')
    await provider.send('hardhat_setCode', [F1600_HELPER, helperCode])
    zknox = await new ZKNOX_dilithium65__factory(ethersSigner).deploy(F1600_HELPER)
    entryPoint = await deployEntryPoint()
    key = keygen(0x11)
    otherKey = keygen(0x22)

    const precompile = await new TestMlDsa65Precompile__factory(ethersSigner).deploy(zknox.address)
    await precompile.register(key.publicKey, key.zknoxKeyBlob, { gasLimit: 15e6 })
    await precompile.register(otherKey.publicKey, otherKey.zknoxKeyBlob, { gasLimit: 15e6 })
    precompileVerifier = await new MlDsa65PrecompileVerifier__factory(ethersSigner).deploy(precompile.address)
  })

  describe('ZKNox verifier and EIP-8355 precompile adapter agree', () => {
    const m = keccak256('0x1234')
    let zknoxHandle: string
    let precompileHandle: string

    before(async () => {
      zknoxHandle = await zknox.callStatic.setKey(key.zknoxKeyBlob)
      await zknox.setKey(key.zknoxKeyBlob, { gasLimit: 15e6 })
      precompileHandle = await precompileVerifier.callStatic.setKey(key.publicKey)
      await precompileVerifier.setKey(key.publicKey)
    })

    it('both accept a FIPS 204 signature over the 32-byte message with an empty context', async () => {
      const sig = sign(key, m)
      expect(await zknox['verify(bytes,bytes32,bytes)'](zknoxHandle, m, sig)).to.equal(MAGIC)
      expect(await precompileVerifier.verify(precompileHandle, m, sig)).to.equal(MAGIC)
    })

    it('both reject the signature for a different message', async () => {
      const sig = sign(key, m)
      const other = keccak256('0x5678')
      expect(await zknox['verify(bytes,bytes32,bytes)'](zknoxHandle, other, sig)).to.equal(FAIL)
      expect(await precompileVerifier.verify(precompileHandle, other, sig)).to.equal(FAIL)
    })

    it('both reject a signature made with a non-empty context', async () => {
      const sig = sign(key, m, '0x01')
      expect(await zknox['verify(bytes,bytes32,bytes)'](zknoxHandle, m, sig)).to.equal(FAIL)
      expect(await precompileVerifier.verify(precompileHandle, m, sig)).to.equal(FAIL)
    })

    it('both reject a signature by another key', async () => {
      const sig = sign(otherKey, m)
      expect(await zknox['verify(bytes,bytes32,bytes)'](zknoxHandle, m, sig)).to.equal(FAIL)
      expect(await precompileVerifier.verify(precompileHandle, m, sig)).to.equal(FAIL)
    })

    it('precompile adapter fails closed on a chain without the precompile', async () => {
      const noPrecompile = await new MlDsa65PrecompileVerifier__factory(ethersSigner).deploy('0x0000000000000000000000000000000000000013')
      const handle = await noPrecompile.callStatic.setKey(key.publicKey)
      await noPrecompile.setKey(key.publicKey)
      expect(await noPrecompile.verify(handle, m, sign(key, m))).to.equal(FAIL)
    })

    it('precompile adapter rejects a key that is not 1952 bytes', async () => {
      await expect(precompileVerifier.setKey('0x1234')).to.be.revertedWith('BadKeyLength(2)')
    })
  })

  describe('account on the ZKNox verifier, migrated to the precompile adapter', () => {
    let account: PqcAccount
    const beneficiary = '0x000000000000000000000000000000000000bEEF'

    before(async () => {
      const factory = await new PqcAccountFactory__factory(ethersSigner).deploy(entryPoint.address, zknox.address)
      const senderCreator = await entryPoint.senderCreator()
      await provider.send('hardhat_setBalance', [senderCreator, toHex(100e18)])
      await factory.connect(await ethers.getImpersonatedSigner(senderCreator)).createAccount(key.zknoxKeyBlob, 0, { gasLimit: 20e6 })
      account = PqcAccount__factory.connect(await factory.getAddress(key.zknoxKeyBlob, 0), ethersSigner)
      await ethersSigner.sendTransaction({ to: account.address, value: parseEther('10') })
    })

    // send a UserOperation calling account.execute(target, value, data), signed with `signer`
    async function sendOp (callData: string, signer: MlDsaKey): Promise<ContractReceipt> {
      const op = fillUserOpDefaults({
        sender: account.address,
        nonce: await account.getNonce(),
        callData,
        verificationGasLimit: 4e6,
        callGasLimit: 4e6,
        maxFeePerGas: 1e9,
        maxPriorityFeePerGas: 1e9
      })
      const userOpHash = await entryPoint.getUserOpHash(packUserOp(op))
      op.signature = sign(signer, userOpHash)
      return await entryPoint.handleOps([packUserOp(op)], beneficiary, { gasLimit: 15e6 }).then(async tx => await tx.wait())
    }
    const revertReasons = (rcpt: ContractReceipt): string[] => rcpt.logs
      .filter(l => l.address === entryPoint.address)
      .map(l => entryPoint.interface.parseLog(l))
      .filter(e => e.name === 'UserOperationRevertReason')
      .map(e => e.args.revertReason)
    const execute = (target: string, value: number, data: string): string =>
      account.interface.encodeFunctionData('execute', [target, value, data])
    const expectSuccessfulUserOperation = (rcpt: ContractReceipt): void => {
      const event = rcpt.events?.find(e =>
        e.address.toLowerCase() === entryPoint.address.toLowerCase() && e.event === 'UserOperationEvent')
      expect(event?.args?.success).to.equal(true)
    }

    it('executes a UserOperation signed with the real key', async () => {
      const rcpt = await sendOp(execute(beneficiary, 1, '0x'), key)
      console.log('        handleOps gas, ZKNox verifier:', rcpt.gasUsed.toString())
      expectSuccessfulUserOperation(rcpt)
      expect(await ethers.provider.getBalance(beneficiary)).to.be.gt(1)
      expect(await account.verifier()).to.equal(zknox.address)
    })

    it('rejects a UserOperation signed with another key', async () => {
      await expect(sendOp(execute(beneficiary, 1, '0x'), otherKey))
        .to.be.revertedWith('FailedOp(0, "AA24 signature error")')
    })

    it('migrateVerifier is only callable by the account itself', async () => {
      await expect(account.migrateVerifier(precompileVerifier.address, key.publicKey, '0x'))
        .to.be.revertedWith(`OnlySelf("${await ethersSigner.getAddress()}")`)
    })

    it('a migration proof from another key reverts and leaves the verifier unchanged', async () => {
      const digest = await account.migrationDigest(precompileVerifier.address, key.publicKey)
      const badProof = sign(otherKey, digest)
      const call = account.interface.encodeFunctionData('migrateVerifier', [precompileVerifier.address, key.publicKey, badProof])
      const rcpt = await sendOp(execute(account.address, 0, call), key)
      // execute() bubbles up migrateVerifier's revert data
      expect(revertReasons(rcpt)).to.deep.equal([account.interface.getSighash('MigrationProofInvalid()')])
      expect(await account.verifier()).to.equal(zknox.address)
    })

    it('does not migrate to a different key even when that key proves the destination handle', async () => {
      const digest = await account.migrationDigest(precompileVerifier.address, otherKey.publicKey)
      const proof = sign(otherKey, digest)
      const newBlob = await precompileVerifier.callStatic.setKey(otherKey.publicKey)
      expect(await precompileVerifier.verify(newBlob, digest, proof)).to.equal(MAGIC)
      const call = account.interface.encodeFunctionData('migrateVerifier', [precompileVerifier.address, otherKey.publicKey, proof])
      const rcpt = await sendOp(execute(account.address, 0, call), key)
      expect(revertReasons(rcpt)).to.deep.equal([account.interface.getSighash('MigrationProofInvalid()')])
      expect(await account.verifier()).to.equal(zknox.address)
    })

    it('migrates to the precompile adapter with the same key, which then validates UserOperations', async () => {
      const digest = await account.migrationDigest(precompileVerifier.address, key.publicKey)
      const call = account.interface.encodeFunctionData('migrateVerifier', [precompileVerifier.address, key.publicKey, sign(key, digest)])
      const migration = await sendOp(execute(account.address, 0, call), key)
      expect(revertReasons(migration)).to.deep.equal([])
      expect(await account.verifier()).to.equal(precompileVerifier.address)

      const before = await ethers.provider.getBalance(beneficiary)
      const rcpt = await sendOp(execute(beneficiary, 7, '0x'), key)
      console.log('        handleOps gas, precompile adapter (ZKNox-backed stand-in, not EIP-8355 pricing):', rcpt.gasUsed.toString())
      expectSuccessfulUserOperation(rcpt)
      expect(await ethers.provider.getBalance(beneficiary)).to.be.gt(before)
    })
  })
})
