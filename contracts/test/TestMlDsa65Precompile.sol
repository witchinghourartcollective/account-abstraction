// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./zknox/ZKNOX_dilithium65.sol";

/**
 * Test stand-in for the EIP-8355 VERIFY_MLDSA65 precompile, which Hardhat
 * doesn't have. It takes the precompile's exact input -- raw 1952-byte
 * FIPS 204 pubkey ++ 3309-byte signature ++ message -- and returns the
 * precompile's 32-byte 1/0 word, delegating the cryptography to the real
 * ZKNox ML-DSA-65 verifier with an empty context.
 *
 * ZKNox needs the expanded key, which can't be derived cheaply on-chain, so
 * tests register (raw key -> ZKNox handle) first. A real precompile needs no
 * registration; that's the only behaviour this mock adds.
 */
contract TestMlDsa65Precompile {
    uint256 internal constant PK_LEN = 1952;
    uint256 internal constant SIG_LEN = 3309;

    ZKNOX_dilithium65 public immutable zknox;
    mapping(bytes32 => bytes) public zknoxHandleOf;

    constructor(ZKNOX_dilithium65 aZknox) {
        zknox = aZknox;
    }

    function register(bytes calldata rawPubkey, bytes calldata expandedBlob) external {
        zknoxHandleOf[keccak256(rawPubkey)] = zknox.setKey(expandedBlob);
    }

    // the precompile input has no selector, so the stand-in has to live in fallback
    // solhint-disable-next-line no-complex-fallback
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length < PK_LEN + SIG_LEN) return abi.encode(uint256(0));
        bytes memory handle = zknoxHandleOf[keccak256(input[:PK_LEN])];
        if (handle.length == 0) return abi.encode(uint256(0));
        bool ok = zknox.verify(handle, input[PK_LEN + SIG_LEN:], input[PK_LEN:PK_LEN + SIG_LEN], "");
        return abi.encode(uint256(ok ? 1 : 0));
    }
}
