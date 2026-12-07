// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/* solhint-disable avoid-low-level-calls */
/* solhint-disable no-inline-assembly */
/* solhint-disable reason-string */

import "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import "../core/BaseAccount.sol";
import "../core/Helpers.sol";
import "../accounts/callback/TokenCallbackHandler.sol";
import "./IMlDsa65Verifier.sol";

/**
 * ERC-4337 account whose UserOperations are authorized by an ML-DSA-65
 * (FIPS 204) signature instead of an ECDSA one -- see IMlDsa65Verifier.sol
 * for the exact scheme and its current experimental/unaudited status.
 *
 * There is no raw-EOA "owner" shortcut here (unlike SimpleAccount): the
 * only key material is the ML-DSA-65 keypair, and the only way to
 * authorize anything -- execute, upgrade, withdraw deposit -- is a
 * UserOperation that validates through the EntryPoint, because that is
 * the only path that runs _validateSignature.
 */
contract PqcAccount is BaseAccount, TokenCallbackHandler, UUPSUpgradeable, Initializable {
    /// Verifier this implementation was built with; used until migrateVerifier() is called.
    IMlDsa65Verifier public immutable initialVerifier;
    IEntryPoint private immutable _entryPoint;

    /// Key handle from verifier().setKey() -- for the ZKNox verifier a packed SSTORE2
    /// pointer blob, for the precompile verifier a pointer to the raw key. Never the key itself.
    bytes public pqcPublicKeyBlob;

    /// Verifier set by migrateVerifier(); zero means initialVerifier. Appended after
    /// pqcPublicKeyBlob so proxies deployed before it existed keep their layout.
    IMlDsa65Verifier private _migratedVerifier;

    /// Domain tag for the migration proof; see migrateVerifier().
    bytes32 public constant MIGRATE_VERIFIER_TYPEHASH = keccak256("PqcAccount.migrateVerifier");

    event PqcAccountInitialized(IEntryPoint indexed entryPoint, IMlDsa65Verifier indexed verifier);
    event VerifierMigrated(IMlDsa65Verifier indexed oldVerifier, IMlDsa65Verifier indexed newVerifier);

    error OnlyEntryPointOrSelf(address sender);
    error UpgradeNotFromUserOp(address sender);
    error OnlySelf(address sender);
    error MigrationProofInvalid();

    // solhint-disable-next-line no-empty-blocks
    receive() external payable {}

    constructor(IEntryPoint anEntryPoint, IMlDsa65Verifier aVerifier) {
        _entryPoint = anEntryPoint;
        initialVerifier = aVerifier;
        _disableInitializers();
    }

    /// @inheritdoc BaseAccount
    function entryPoint() public view virtual override returns (IEntryPoint) {
        return _entryPoint;
    }

    /// The verifier UserOperations are currently checked against.
    function verifier() public view returns (IMlDsa65Verifier) {
        IMlDsa65Verifier migrated = _migratedVerifier;
        return address(migrated) == address(0) ? initialVerifier : migrated;
    }

    /**
     * @param pubkey The pre-expanded ML-DSA-65 key blob verifier.setKey()
     *               expects (A_hat || t1 || tr, ~40,320 bytes) -- NOT the
     *               raw ~1952-byte FIPS 204 public key; see
     *               IMlDsa65Verifier.setKey's docs for how to produce it.
     *               Stored on-chain via verifier.setKey(); this contract
     *               only ever holds the resulting pointer blob, never the
     *               full expanded key, to keep this account's own storage cheap.
     */
    function initialize(bytes calldata pubkey) public virtual initializer {
        pqcPublicKeyBlob = initialVerifier.setKey(pubkey);
        emit PqcAccountInitialized(entryPoint(), initialVerifier);
    }

    /// implement template method of BaseAccount
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        virtual
        override
        returns (uint256 validationData)
    {
        bytes4 magicValue = verifier().verify(pqcPublicKeyBlob, userOpHash, userOp.signature);
        if (magicValue != IMlDsa65Verifier.verify.selector) {
            return SIG_VALIDATION_FAILED;
        }
        return SIG_VALIDATION_SUCCESS;
    }

    /**
     * Switch to another IMlDsa65Verifier -- e.g. from the ZKNox contract to the
     * EIP-8355 precompile once a chain ships it -- keeping the same ML-DSA-65 key.
     * Only callable by the account itself, i.e. via execute() in a UserOperation
     * already validated against the current key.
     *
     * The new verifier must also accept `proof`, a signature by the same key over
     * migrationDigest(newVerifier, keyInput). That proves the new key handle
     * verifies a key the holder controls, so a wrong keyInput reverts here instead
     * of leaving the account unable to validate any later UserOperation.
     *
     * @param newVerifier The verifier to switch to.
     * @param keyInput    What newVerifier.setKey() expects for the same key (the raw
     *                    1952-byte key for the precompile verifier, the expanded blob for ZKNox).
     * @param proof       ML-DSA-65 signature over migrationDigest(newVerifier, keyInput).
     */
    function migrateVerifier(IMlDsa65Verifier newVerifier, bytes calldata keyInput, bytes calldata proof) external {
        if (msg.sender != address(this)) revert OnlySelf(msg.sender);
        bytes memory newBlob = newVerifier.setKey(keyInput);
        bytes32 digest = migrationDigest(newVerifier, keyInput);
        if (
            verifier().verify(pqcPublicKeyBlob, digest, proof) != IMlDsa65Verifier.verify.selector ||
            newVerifier.verify(newBlob, digest, proof) != IMlDsa65Verifier.verify.selector
        ) {
            revert MigrationProofInvalid();
        }
        emit VerifierMigrated(verifier(), newVerifier);
        pqcPublicKeyBlob = newBlob;
        _migratedVerifier = newVerifier;
    }

    /// Message the key signs to authorize a migration; bound to this account, chain and target.
    function migrationDigest(IMlDsa65Verifier newVerifier, bytes calldata keyInput) public view returns (bytes32) {
        return keccak256(abi.encode(
            MIGRATE_VERIFIER_TYPEHASH, block.chainid, address(this), newVerifier, keccak256(keyInput)
        ));
    }

    /**
     * check current account deposit in the entryPoint
     */
    function getDeposit() public virtual view returns (uint256) {
        return entryPoint().balanceOf(address(this));
    }

    /**
     * deposit more funds for this account in the entryPoint
     */
    function addDeposit() public payable {
        entryPoint().depositTo{value: msg.value}(address(this));
    }

    /**
     * withdraw value from the account's deposit.
     * Only reachable via a validated UserOperation calling execute(address(this), 0, ...)
     * -- see _requireForExecute / BaseAccount's default (EntryPoint-only).
     */
    function withdrawDepositTo(address payable withdrawAddress, uint256 amount) public virtual {
        if (msg.sender != address(entryPoint()) && msg.sender != address(this)) revert OnlyEntryPointOrSelf(msg.sender);
        entryPoint().withdrawTo(withdrawAddress, amount);
    }

    function _authorizeUpgrade(address newImplementation) internal view override {
        (newImplementation);
        // upgrades must go through a validated UserOperation (execute -> self-call)
        if (msg.sender != address(this)) revert UpgradeNotFromUserOp(msg.sender);
    }
}
