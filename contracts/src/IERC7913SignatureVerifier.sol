// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title IERC7913SignatureVerifier
/// @notice Finalized Ethereum ERC-7913 interface for non-EOA / post-quantum signature verifiers.
///         Allows any ERC-7913-compatible smart account (e.g., OpenZeppelin 5.x, Safe modules)
///         to plug in a stateless post-quantum verifier directly via `(verifier || key)`.
interface IERC7913SignatureVerifier {
    /// @notice Verifies `signature` as a valid signature of `hash` by `key`.
    /// @return `IERC7913SignatureVerifier.verify.selector` (`0x024ad318`) if valid,
    ///         or `0xffffffff` on invalid signature or key.
    function verify(
        bytes calldata key,
        bytes32 hash,
        bytes calldata signature
    ) external view returns (bytes4);
}
