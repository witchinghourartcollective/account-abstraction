Vendored from [ZKNoxHQ/ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM) (branch `mldsa-65`, MIT),
plus its dependencies [ZKNOXHQ/InterfaceVerifier](https://github.com/ZKNOXHQ/InterfaceVerifier) (`IVerifier.sol`, MIT)
and [0xsequence/sstore2](https://github.com/0xsequence/sstore2) (`SSTORE2.sol`, `Bytecode.sol`, MIT).
Only the import paths were changed, to make them relative (marked `// vendored:`).

Test use only: this lets the PqcAccount tests run the real ML-DSA-65 verifier (it passes NIST's
ML-DSA-65 KAT and ACVP sigVer vectors). Its authors mark it experimental and unaudited.
The Keccak-f[1600] helper that `ZKNOX_dilithium65` binds by code hash is `test/fixtures/f1600_170.hex`.
