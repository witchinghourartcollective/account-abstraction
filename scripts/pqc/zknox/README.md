Vendored from [ZKNoxHQ/ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM), branch `mldsa-65` (MIT).
Changes: renamed `.js` to `.mjs` (this repo is CommonJS), and ported the one ethers v6 call
(`ethers.AbiCoder.defaultAbiCoder()`) to ethers v5 (`ethers.utils.defaultAbiCoder`).
Used only by tests and scripts to sign with ML-DSA-65 and expand FIPS 204 public keys for `ZKNOX_dilithium65.setKey`.
