// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IPqValidator
/// @notice Modular post-quantum authorization validator interface for ZK-ACE v2 smart accounts.
///         Supports stateless hash-based signatures (SPHINCS- C7), true-ZK STARK proofs (v2),
///         and future EVM post-quantum precompiles (EIP-8051 / EIP-8052 / EIP-8141) without
///         requiring users to migrate vault addresses or funds.
interface IPqValidator {
    /// @notice Verify a post-quantum authorization payload for an ERC-4337 UserOperation.
    /// @dev MUST return false (never revert) on malformed or invalid proofs so ERC-4337
    ///      gas estimation (`eth_estimateUserOperationGas`) succeeds cleanly.
    /// @param commitment  32-byte canonical identity commitment stored by the account.
    /// @param messageHash ERC-4337 userOpHash supplied by EntryPoint v0.7.
    /// @param zkNonce     Monotonic account-local replay-prevention nonce.
    /// @param chainId     Current `block.chainid` for cross-chain domain separation.
    /// @param proofData   Opaque validator-specific proof or signature bytes.
    /// @return valid      True if and only if authorization is cryptographically valid.
    function verify(
        bytes32 commitment,
        bytes32 messageHash,
        uint256 zkNonce,
        uint256 chainId,
        bytes calldata proofData
    ) external view returns (bool valid);

    /// @notice Verify an EIP-1271 off-chain message digest signature (domain-separated from UserOps).
    /// @dev MUST return false (never revert) on malformed or invalid proofs.
    function verifyEip1271(
        bytes32 commitment,
        address account,
        bytes32 digest,
        uint256 chainId,
        bytes calldata proofData
    ) external view returns (bool valid);

    /// @notice Check whether a 32-byte commitment is canonical and non-degenerate for this validator.
    function isValidCommitment(bytes32 commitment) external pure returns (bool);

    /// @notice Human-readable identifier of this validator's cryptographic scheme.
    function schemeName() external pure returns (string memory);
}
