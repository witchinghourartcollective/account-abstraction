// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/* solhint-disable no-inline-assembly */

import "./IMlDsa65Verifier.sol";

/**
 * IMlDsa65Verifier backed by the EIP-8355 ML-DSA-65 precompile
 * (`VERIFY_MLDSA65`, input `pubkey ++ signature ++ message`, returns a
 * 32-byte 1 on success and 0 otherwise, empty FIPS 204 context).
 *
 * It verifies exactly what ZKNOX_dilithium65.verify(pk, bytes32 m, sig)
 * verifies -- ML-DSA-65 over the 32-byte message m with an empty context
 * (M' = 0x00 || 0x00 || m) -- so a PqcAccount can migrate between the two
 * without changing its key or how it signs.
 *
 * EIP-8355 is a Draft: the precompile address is a constructor argument
 * (0x13 in the current draft), not a constant. On a chain without the
 * precompile, the call returns no data and every signature fails closed.
 *
 * Unlike the ZKNox verifier, setKey takes the raw 1952-byte FIPS 204 public
 * key, not an expanded blob: the precompile does its own ExpandA.
 */
contract MlDsa65PrecompileVerifier is IMlDsa65Verifier {
    uint256 public constant PK_LEN = 1952;
    uint256 public constant SIG_LEN = 3309;

    address public immutable precompile;

    error BadKeyLength(uint256 length);
    error KeyStoreFailed();

    constructor(address aPrecompile) {
        precompile = aPrecompile;
    }

    /**
     * @param pubkey Raw 1952-byte FIPS 204 ML-DSA-65 public key.
     * @return pk 20-byte address of the SSTORE2-style contract holding it.
     */
    // signature must match IMlDsa65Verifier.setKey (memory param)
    // solhint-disable-next-line gas-calldata-parameters
    function setKey(bytes memory pubkey) external returns (bytes memory pk) {
        if (pubkey.length != PK_LEN) revert BadKeyLength(pubkey.length);
        // init code: copy the runtime (0x00 ++ pubkey) into memory and return it;
        // the leading STOP byte keeps the data contract from being callable.
        bytes memory initCode = abi.encodePacked(
            hex"61", uint16(PK_LEN + 1), // PUSH2 runtime length
            hex"80600c6000396000f3",     // DUP1 PUSH1 12 PUSH1 0 CODECOPY PUSH1 0 RETURN
            hex"00",
            pubkey
        );
        address pointer;
        assembly ("memory-safe") {
            pointer := create(0, add(initCode, 32), mload(initCode))
        }
        if (pointer == address(0)) revert KeyStoreFailed();
        return abi.encodePacked(pointer);
    }

    /// @inheritdoc IMlDsa65Verifier
    function verify(bytes calldata pk, bytes32 m, bytes calldata signature) external view returns (bytes4) {
        if (pk.length != 20 || signature.length != SIG_LEN) return 0xFFFFFFFF;
        address pointer = address(bytes20(pk));
        if (pointer.code.length != PK_LEN + 1) return 0xFFFFFFFF;

        bytes memory pubkey = new bytes(PK_LEN);
        assembly ("memory-safe") {
            extcodecopy(pointer, add(pubkey, 32), 1, PK_LEN)
        }

        (bool ok, bytes memory ret) = precompile.staticcall(abi.encodePacked(pubkey, signature, m));
        if (ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1) {
            return IMlDsa65Verifier.verify.selector;
        }
        return 0xFFFFFFFF;
    }
}
