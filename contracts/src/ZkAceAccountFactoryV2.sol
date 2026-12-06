// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "account-abstraction/interfaces/IEntryPoint.sol";
import "./IPqValidator.sol";
import "./ZkAceAccountV2.sol";

/// @title ZkAceAccountFactoryV2
/// @notice ERC-4337 compliant idempotent deterministic CREATE2 factory for ZkAceAccountV2 vaults.
///
/// @dev Supports both Pure Post-Quantum vaults (`guardian == address(0)`) and 2-of-2 Hybrid
///      Hardware + Post-Quantum vaults (`guardian != address(0)`).
///      Idempotent deployment prevents CREATE2 front-running / AA13 DoS.
contract ZkAceAccountFactoryV2 {
    IEntryPoint public immutable entryPoint;
    IPqValidator public immutable defaultValidator;

    event AccountCreated(
        address indexed account,
        address indexed validator,
        bytes32 indexed idCom,
        address guardian,
        uint256 salt
    );

    error InvalidEntryPoint();
    error InvalidValidator();
    error InvalidCommitment();

    constructor(IEntryPoint entryPoint_, IPqValidator defaultValidator_) {
        if (address(entryPoint_) == address(0)) revert InvalidEntryPoint();
        if (address(defaultValidator_) == address(0) || address(defaultValidator_).code.length == 0) {
            revert InvalidValidator();
        }
        entryPoint = entryPoint_;
        defaultValidator = defaultValidator_;
    }

    function createDefaultAccount(bytes32 idCom, uint256 salt) external returns (ZkAceAccountV2) {
        return createHybridAccount(defaultValidator, idCom, address(0), salt);
    }

    function getDefaultAddress(bytes32 idCom, uint256 salt) external view returns (address) {
        return getHybridAddress(defaultValidator, idCom, address(0), salt);
    }

    function createAccount(
        IPqValidator validator,
        bytes32 idCom,
        uint256 salt
    ) external returns (ZkAceAccountV2) {
        return createHybridAccount(validator, idCom, address(0), salt);
    }

    function getAddress(
        IPqValidator validator,
        bytes32 idCom,
        uint256 salt
    ) external view returns (address) {
        return getHybridAddress(validator, idCom, address(0), salt);
    }

    function createHybridAccount(
        IPqValidator validator,
        bytes32 idCom,
        address guardian,
        uint256 salt
    ) public returns (ZkAceAccountV2) {
        if (address(validator) == address(0) || address(validator).code.length == 0) {
            revert InvalidValidator();
        }
        if (!validator.isValidCommitment(idCom)) revert InvalidCommitment();

        address predicted = getHybridAddress(validator, idCom, guardian, salt);
        if (predicted.code.length > 0) {
            return ZkAceAccountV2(payable(predicted));
        }

        bytes32 create2Salt = _computeSalt(validator, idCom, guardian, salt);
        ZkAceAccountV2 account = new ZkAceAccountV2{salt: create2Salt}(
            entryPoint,
            validator,
            idCom,
            guardian
        );
        emit AccountCreated(address(account), address(validator), idCom, guardian, salt);
        return account;
    }

    function getHybridAddress(
        IPqValidator validator,
        bytes32 idCom,
        address guardian,
        uint256 salt
    ) public view returns (address) {
        bytes32 create2Salt = _computeSalt(validator, idCom, guardian, salt);
        bytes32 initCodeHash = keccak256(
            abi.encodePacked(
                type(ZkAceAccountV2).creationCode,
                abi.encode(entryPoint, validator, idCom, guardian)
            )
        );
        bytes32 hash = keccak256(
            abi.encodePacked(bytes1(0xff), address(this), create2Salt, initCodeHash)
        );
        return address(uint160(uint256(hash)));
    }

    function _computeSalt(
        IPqValidator validator,
        bytes32 idCom,
        address guardian,
        uint256 salt
    ) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(address(validator), idCom, guardian, salt));
    }
}
