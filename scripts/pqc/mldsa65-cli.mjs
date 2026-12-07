#!/usr/bin/env node
// ML-DSA-65 (FIPS 204) helper for tests and scripts. Prints one JSON object.
//
//   keygen <seed32hex>          -> { publicKey, secretKey, zknoxKeyBlob }
//   sign <secretKeyHex> <msgHex> [ctxHex]
//                               -> { signature }   deterministic (rnd = 0^32)
//
// publicKey is the raw 1952-byte FIPS 204 key: the EIP-8355 precompile input.
// zknoxKeyBlob is the expanded form ZKNOX_dilithium65.setKey expects.
import { keygen, sign, publicKeyToBlob65, hexToBytes, bytesToHex } from './zknox/mldsa65.mjs'

const [cmd, ...args] = process.argv.slice(2)

if (cmd === 'keygen') {
  const { publicKey, secretKey } = keygen(hexToBytes(args[0]))
  console.log(JSON.stringify({
    publicKey: bytesToHex(publicKey),
    secretKey: bytesToHex(secretKey),
    zknoxKeyBlob: publicKeyToBlob65(publicKey)
  }))
} else if (cmd === 'sign') {
  const context = args[2] != null ? hexToBytes(args[2]) : undefined
  const signature = sign(hexToBytes(args[1]), hexToBytes(args[0]), { context })
  console.log(JSON.stringify({ signature: bytesToHex(signature) }))
} else {
  console.error('usage: mldsa65-cli.mjs keygen <seed32hex> | sign <skHex> <msgHex> [ctxHex]')
  process.exit(1)
}
