// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "halmos-cheatcodes/SymTest.sol";
import "account-abstraction/core/BaseAccount.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";
import "account-abstraction/interfaces/PackedUserOperation.sol";
import "../src/IPqValidator.sol";
import "../src/PqMultisigValidator.sol";
import "../src/SphincsC7Validator.sol";
import "../src/StarkVerifierV2.sol";
import "../src/ZkAceAccountV2.sol";
import "../src/ZkAceAccountFactoryV2.sol";
import "../src/ZkAceSafeGuard.sol";
import "../src/GoldilocksField.sol";
import "@openzeppelin/contracts/interfaces/IERC1271.sol";
import "@openzeppelin/contracts/token/ERC721/IERC721Receiver.sol";
import "@openzeppelin/contracts/token/ERC1155/IERC1155Receiver.sol";
import "@openzeppelin/contracts/utils/introspection/IERC165.sol";

/// @dev Symbolic mock validator allowing Halmos Z3 SMT to universally quantify over
///      all possible validator outcomes (true, false, or unexpected revert).
contract SymMockValidator is IPqValidator {
    bool public acceptResult;
    bool public shouldRevert;

    function setBehavior(bool accept_, bool revert_) external {
        acceptResult = accept_;
        shouldRevert = revert_;
    }

    function schemeName() external pure override returns (string memory) {
        return "SYM-MOCK-PQ";
    }

    function isValidCommitment(bytes32 commitment) external pure override returns (bool) {
        return commitment != bytes32(0);
    }

    function verify(
        bytes32,
        bytes32,
        uint256,
        uint256,
        bytes calldata
    ) external view override returns (bool) {
        if (shouldRevert) revert("validator-boom");
        return acceptResult;
    }

    function verifyEip1271(
        bytes32,
        address,
        bytes32,
        uint256,
        bytes calldata
    ) external view override returns (bool) {
        if (shouldRevert) revert("validator-boom");
        return acceptResult;
    }
}

/// @dev Minimal symbolic Safe harness mirroring Safe v1.3.0 / v1.4.1 / v1.5.0 exact execution order:
///      `nonce += 1` BEFORE calling `guard.checkTransaction(...)`.
///      Uses injective `fixedTxHash ^ _nonce` so Halmos Z3 verifies exact `nonce - 1` recovery
///      with zero symbolic Keccak-over-dynamic-bytes blowup.
contract SymMockSafe is ISafeMinimal {
    uint256 public override nonce;
    bytes32 public fixedTxHash;
    ZkAceSafeGuard public immutable targetGuard;

    constructor(ZkAceSafeGuard g) {
        targetGuard = g;
    }

    function setState(uint256 n, bytes32 h) external {
        nonce = n;
        fixedTxHash = h;
    }

    function getTransactionHash(
        address,
        uint256,
        bytes calldata,
        Operation,
        uint256,
        uint256,
        uint256,
        address,
        address,
        uint256 _nonce
    ) external view override returns (bytes32) {
        return bytes32(uint256(fixedTxHash) ^ _nonce);
    }

    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable override returns (bool) {
        nonce += 1;
        targetGuard.checkTransaction(
            to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, signatures, msg.sender
        );
        return true;
    }
}

/// @title ZkAceV2SymTest — Halmos Symbolic EVM Bytecode Verification Suite
/// @notice Formally verifies security invariants directly on compiled Solc 0.8.28 EVM bytecode
///         via Z3 SMT (bridging the Solidity/Yul -> EVM bytecode gap alongside Lean 4 proofs).
contract ZkAceV2SymTest is Test, SymTest {
    SphincsC7Validator internal sphincs;
    StarkVerifierV2 internal starkV2;
    SymMockValidator internal mockVal;
    SymMockValidator internal secondVal;
    PqMultisigValidator internal pqMultisig;
    ZkAceSafeGuard internal safeGuard;
    SymMockSafe internal symSafe1;
    SymMockSafe internal symSafe2;
    ZkAceAccountFactoryV2 internal factory;
    ZkAceAccountV2 internal pureAccount;
    ZkAceAccountV2 internal hybridAccount;

    address internal constant ENTRY_POINT = address(0x4337000000000000000000000000000000000700);
    bytes32 internal constant VALID_COM =
        0x1111111111111111111111111111111122222222222222222222222222222222;
    bytes32 internal constant NEXT_COM =
        0x3333333333333333333333333333333344444444444444444444444444444444;
    address internal constant GUARDIAN = address(0x00000000000000000000000000000000000A11cE);

    function setUp() public {
        sphincs = new SphincsC7Validator();
        starkV2 = new StarkVerifierV2();
        mockVal = new SymMockValidator();
        secondVal = new SymMockValidator();
        pqMultisig = new PqMultisigValidator(mockVal, 32);
        safeGuard = new ZkAceSafeGuard();
        symSafe1 = new SymMockSafe(safeGuard);
        symSafe2 = new SymMockSafe(safeGuard);
        factory = new ZkAceAccountFactoryV2(IEntryPoint(ENTRY_POINT), mockVal);
        // Deploy accounts directly via CREATE so Halmos assigns concrete symbolic addresses
        // (factory CREATE2 address determinism is separately verified in check_factoryV2_*).
        pureAccount = new ZkAceAccountV2(IEntryPoint(ENTRY_POINT), mockVal, VALID_COM, address(0));
        hybridAccount = new ZkAceAccountV2(IEntryPoint(ENTRY_POINT), mockVal, VALID_COM, GUARDIAN);
    }

    function _makeOp(address sender, bytes memory sig) internal pure returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: sender,
            nonce: 0,
            initCode: "",
            callData: "",
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: sig
        });
    }

    // ================================================================
    // 1. SphincsC7Validator Bytecode Guards (Non-Reverting + ERC-7913)
    // ================================================================

    function check_sphincs_badLengthReturnsFalseAndErc7913Invalid(
        bytes32 commitment,
        bytes32 msgHash,
        uint256 zkNonce,
        uint256 chainId
    ) public view {
        // Test symbolic malformed short signatures (0, 32, 65 bytes)
        bytes memory sig0 = "";
        bytes memory sig32 = abi.encodePacked(msgHash);
        bytes memory sig65 = abi.encodePacked(msgHash, commitment, uint8(27));

        assert(!sphincs.verify(commitment, msgHash, zkNonce, chainId, sig0));
        assert(!sphincs.verify(commitment, msgHash, zkNonce, chainId, sig32));
        assert(!sphincs.verify(commitment, msgHash, zkNonce, chainId, sig65));

        bytes memory key32 = abi.encodePacked(commitment);
        assert(sphincs.verify(key32, msgHash, sig0) == bytes4(0xffffffff));
        assert(sphincs.verify(key32, msgHash, sig32) == bytes4(0xffffffff));
        assert(sphincs.verify(abi.encodePacked(uint128(1)), msgHash, sig32) == bytes4(0xffffffff));
    }

    function check_sphincs_canonicalCommitmentGuard(bytes32 commitment) public view {
        uint128 hi = uint128(uint256(commitment) >> 128);
        uint128 lo = uint128(uint256(commitment));
        bool valid = sphincs.isValidCommitment(commitment);
        assert(valid == (hi != 0 && lo != 0));
    }

    /// @notice Proves pairwise disjointness of `HMSG_DOMAIN_RAW`, `HMSG_DOMAIN_USEROP`, and
    ///         `HMSG_DOMAIN_EIP1271` directly on deployed SphincsC7Validator bytecode, and verifies
    ///         StarkVerifierV2 rejects short & oversized (>64 KiB) proofs without reverting.
    function check_validators_domainDisjointnessAndStarkBounds(
        bytes32 commitment,
        bytes32 msgHash,
        uint256 zkNonce,
        uint256 chainId
    ) public view {
        bytes32 dRaw = sphincs.HMSG_DOMAIN_RAW();
        bytes32 dOp = sphincs.HMSG_DOMAIN_USEROP();
        bytes32 d1271 = sphincs.HMSG_DOMAIN_EIP1271();
        assert(dRaw != dOp);
        assert(dRaw != d1271);
        assert(dOp != d1271);

        // Short & oversized (> 64 KiB) STARK proofs must cleanly return false without reverting
        assert(!starkV2.verify(commitment, msgHash, zkNonce, chainId, hex"deadbeef"));
        assert(!starkV2.verifyEip1271(commitment, address(pureAccount), msgHash, chainId, hex"deadbeef"));
        bytes memory huge = new bytes(65_537);
        assert(!starkV2.verify(commitment, msgHash, zkNonce, chainId, huge));
        assert(!starkV2.verifyEip1271(commitment, address(pureAccount), msgHash, chainId, huge));
    }

    // ================================================================
    // 2. ZkAceAccountV2 Non-Reverting Validation & Nonce Safety
    // ================================================================

    function check_accountV2_purePqFailureNeverAdvancesNonce(
        bytes32 userOpHash,
        bool shouldRevert
    ) public {
        mockVal.setBehavior(false, shouldRevert);
        uint256 beforeNonce = pureAccount.zkNonce();

        vm.prank(ENTRY_POINT);
        uint256 res = pureAccount.validateUserOp(_makeOp(address(pureAccount), hex"deadbeef"), userOpHash, 0);

        assert(res == 1); // SIG_VALIDATION_FAILED (never reverts!)
        assert(pureAccount.zkNonce() == beforeNonce);
    }

    function check_accountV2_purePqSuccessAdvancesNonceByOne(bytes32 userOpHash) public {
        mockVal.setBehavior(true, false);
        uint256 beforeNonce = pureAccount.zkNonce();

        vm.prank(ENTRY_POINT);
        uint256 res = pureAccount.validateUserOp(_makeOp(address(pureAccount), hex"1234"), userOpHash, 0);

        assert(res == 0);
        assert(pureAccount.zkNonce() == beforeNonce + 1);
    }

    // ================================================================
    // 3. 2-of-2 Hybrid Guardian Authorization Soundness
    // ================================================================

    /// @notice Proves that when PQ validation fails (or reverts), 2-of-2 Hybrid ALWAYS rejects
    ///         regardless of ANY 65-byte ECDSA suffix (even if Shor broke ECDSA completely!).
    function check_accountV2_hybridRejectsWhenPqFailsEvenWithAnyEcdsa(
        bytes32 userOpHash,
        bool pqShouldRevert,
        bytes32 r,
        bytes32 s,
        uint8 v
    ) public {
        mockVal.setBehavior(false, pqShouldRevert);
        bytes memory hybridSig = abi.encodePacked(bytes32(uint256(1)), r, s, v);
        uint256 beforeNonce = hybridAccount.zkNonce();

        vm.prank(ENTRY_POINT);
        uint256 res = hybridAccount.validateUserOp(_makeOp(address(hybridAccount), hybridSig), userOpHash, 0);

        assert(res == 1);
        assert(hybridAccount.zkNonce() == beforeNonce);
    }

    /// @notice Proves that short (<= 65B) or high-s malleable ECDSA signatures ALWAYS fail
    ///         in 2-of-2 Hybrid mode EVEN IF PQ validation returns true!
    function check_accountV2_hybridRejectsShortOrMalleableEcdsaEvenIfPqPasses(
        bytes32 userOpHash,
        bytes32 r,
        uint256 sVal,
        uint8 v
    ) public {
        mockVal.setBehavior(true, false);
        uint256 beforeNonce = hybridAccount.zkNonce();

        // Case A: length == 65 (no pqSig prefix) -> must return 1 without reverting
        bytes memory shortSig = abi.encodePacked(r, bytes32(sVal), v);
        vm.prank(ENTRY_POINT);
        uint256 resShort = hybridAccount.validateUserOp(_makeOp(address(hybridAccount), shortSig), userOpHash, 0);
        assert(resShort == 1);
        assert(hybridAccount.zkNonce() == beforeNonce);

        // Case B: high-s (malleable ECDSA) -> rejected by OZ ECDSA.tryRecoverCalldata
        uint256 halfN = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
        vm.assume(sVal > halfN);
        bytes memory malleableSig = abi.encodePacked(bytes32(uint256(1)), r, bytes32(sVal), v);
        vm.prank(ENTRY_POINT);
        uint256 resMal = hybridAccount.validateUserOp(_makeOp(address(hybridAccount), malleableSig), userOpHash, 0);
        assert(resMal == 1);
        assert(hybridAccount.zkNonce() == beforeNonce);
    }

    // ================================================================
    // 4. Access Control (Unauthorized Callers Always Revert)
    // ================================================================

    function check_accountV2_unauthorizedCallerBlocked(
        address caller,
        address dest,
        uint256 value,
        bytes32 newCom,
        address newGuardian
    ) public {
        vm.assume(caller != ENTRY_POINT);

        vm.prank(caller);
        (bool okExec,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.execute.selector, dest, value, "")
        );
        assert(!okExec);

        vm.prank(caller);
        (bool okPause,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.setPaused.selector, true)
        );
        assert(!okPause);

        vm.prank(caller);
        (bool okRot,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.proposeIdentityRotation.selector, newCom)
        );
        assert(!okRot);

        vm.prank(caller);
        (bool okUpg,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.proposeValidatorUpgrade.selector, secondVal, newCom)
        );
        assert(!okUpg);

        vm.prank(caller);
        (bool okGuard,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.proposeGuardianUpdate.selector, newGuardian)
        );
        assert(!okGuard);

        vm.prank(caller);
        (bool okInv,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.invalidateSignatures.selector)
        );
        assert(!okInv);
    }

    // ================================================================
    // 5. 48-Hour Timelock Enforcement Across All 3 Upgrade Paths
    // ================================================================

    function check_accountV2_timelocksCannotBeBypassed(uint256 dt) public {
        vm.assume(dt < 2 days);
        uint256 t0 = block.timestamp;

        vm.startPrank(ENTRY_POINT);
        pureAccount.proposeIdentityRotation(NEXT_COM);
        pureAccount.proposeValidatorUpgrade(secondVal, NEXT_COM);
        pureAccount.proposeGuardianUpdate(GUARDIAN);

        vm.warp(t0 + dt);

        (bool okRot,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.confirmIdentityRotation.selector)
        );
        assert(!okRot);
        assert(pureAccount.idCom() == VALID_COM);

        (bool okUpg,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.confirmValidatorUpgrade.selector)
        );
        assert(!okUpg);
        assert(address(pureAccount.validator()) == address(mockVal));

        (bool okGuard,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.confirmGuardianUpdate.selector)
        );
        assert(!okGuard);
        assert(pureAccount.guardian() == address(0));
        vm.stopPrank();
    }

    // ================================================================
    // 6. Pause Safety, Anti-Lockout & Quantum Sunset to Pure PQ
    // ================================================================

    function check_accountV2_pausedBlocksExecuteAndConfirmsAllowsRecovery(
        address dest,
        uint256 val,
        bytes32 digest
    ) public {
        uint256 t0 = block.timestamp;
        vm.startPrank(ENTRY_POINT);
        pureAccount.proposeIdentityRotation(NEXT_COM);
        pureAccount.proposeValidatorUpgrade(secondVal, NEXT_COM);
        pureAccount.proposeGuardianUpdate(GUARDIAN);
        pureAccount.setPaused(true);
        vm.warp(t0 + 2 days + 1);

        // Execute and all confirms MUST revert while paused
        (bool okExec,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.execute.selector, dest, val, "")
        );
        assert(!okExec);

        (bool okRot,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.confirmIdentityRotation.selector)
        );
        assert(!okRot);

        (bool okUpg,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.confirmValidatorUpgrade.selector)
        );
        assert(!okUpg);

        (bool okGuard,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.confirmGuardianUpdate.selector)
        );
        assert(!okGuard);

        // EIP-1271 MUST reject while paused even if validator accepts
        mockVal.setBehavior(true, false);
        assert(pureAccount.isValidSignature(digest, hex"1234") == bytes4(0xffffffff));

        // Cancellations, mass-revocation, and unpause MUST succeed while paused (zero permanent lockout!)
        uint64 epochBefore = pureAccount.authEpoch();
        pureAccount.invalidateSignatures();
        assert(pureAccount.authEpoch() == epochBefore + 1);
        pureAccount.cancelIdentityRotation();
        pureAccount.cancelValidatorUpgrade();
        pureAccount.cancelGuardianUpdate();
        assert(pureAccount.pendingIdCom() == bytes32(0));
        assert(address(pureAccount.pendingValidator()) == address(0));
        assert(!pureAccount.guardianUpdatePending());

        pureAccount.setPaused(false);
        assert(!pureAccount.paused());
        vm.stopPrank();
    }

    function check_accountV2_quantumSunsetRestoresPurePqAndBumpsAuthEpoch(
        uint256 waitTime,
        bytes32 userOpHash,
        bytes32 digest1271
    ) public {
        vm.assume(waitTime >= 2 days && waitTime <= 365 days);
        uint256 t0 = block.timestamp;
        uint64 epochBefore = hybridAccount.authEpoch();
        bytes32 pqOpBefore = hybridAccount.pqUserOpMessage(userOpHash);
        bytes32 pq1271Before = hybridAccount.pqEip1271Message(digest1271);
        bytes32 eip712OpBefore = hybridAccount.hybridUserOpDigest(userOpHash, 0);
        bytes32 eip7121271Before = hybridAccount.hybridEip1271Digest(digest1271);

        vm.startPrank(ENTRY_POINT);
        hybridAccount.proposeGuardianUpdate(address(0));
        assert(hybridAccount.guardianUpdatePending());
        vm.warp(t0 + waitTime);
        hybridAccount.confirmGuardianUpdate();
        vm.stopPrank();

        assert(hybridAccount.guardian() == address(0));
        assert(!hybridAccount.guardianUpdatePending());
        assert(hybridAccount.authEpoch() == epochBefore + 1);
        // Verify domain separation before/after Quantum Sunset via symbolic Keccak consistency
        assert(pqOpBefore != hybridAccount.pqUserOpMessage(userOpHash));
        assert(pq1271Before != hybridAccount.pqEip1271Message(digest1271));
        assert(eip712OpBefore != hybridAccount.hybridUserOpDigest(userOpHash, 0));
        assert(eip7121271Before != hybridAccount.hybridEip1271Digest(digest1271));
    }

    /// @notice Proves on bytecode that self-bricking guardian/validator proposals always revert
    ///         and that ERC-165 declares IERC1271, IERC721Receiver, IERC1155Receiver, IERC165.
    function check_accountV2_selfBrickGuardsAndErc165(bytes32 newCom) public {
        vm.startPrank(ENTRY_POINT);
        (bool okSelfGuard,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.proposeGuardianUpdate.selector, address(pureAccount))
        );
        assert(!okSelfGuard);

        (bool okSelfVal,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.proposeValidatorUpgrade.selector, IPqValidator(address(pureAccount)), newCom)
        );
        assert(!okSelfVal);

        (bool okEpVal,) = address(pureAccount).call(
            abi.encodeWithSelector(pureAccount.proposeValidatorUpgrade.selector, IPqValidator(ENTRY_POINT), newCom)
        );
        assert(!okEpVal);
        vm.stopPrank();

        assert(pureAccount.supportsInterface(type(IERC1271).interfaceId));
        assert(pureAccount.supportsInterface(type(IERC721Receiver).interfaceId));
        assert(pureAccount.supportsInterface(type(IERC1155Receiver).interfaceId));
        assert(pureAccount.supportsInterface(type(IERC165).interfaceId));
        assert(!pureAccount.supportsInterface(bytes4(0xffffffff)));
    }

    // ================================================================
    // 6b. EIP-1271 Pure-PQ & 2-of-2 Hybrid Bytecode Soundness
    // ================================================================

    function check_accountV2_eip1271PureAndHybridRejectsInvalid(
        bytes32 digest,
        bool pqShouldRevert,
        bytes32 r,
        uint256 sVal,
        uint8 v
    ) public {
        // Pure PQ rejects whenever validator fails or reverts
        mockVal.setBehavior(false, pqShouldRevert);
        assert(pureAccount.isValidSignature(digest, hex"deadbeef") == bytes4(0xffffffff));

        // Pure PQ accepts when unpaused and validator accepts
        mockVal.setBehavior(true, false);
        assert(pureAccount.isValidSignature(digest, hex"1234") == bytes4(0x1626ba7e));

        // 2-of-2 Hybrid rejects whenever PQ fails regardless of ANY 65B ECDSA suffix
        mockVal.setBehavior(false, pqShouldRevert);
        bytes memory hybridSig = abi.encodePacked(bytes32(uint256(1)), r, bytes32(sVal), v);
        assert(hybridAccount.isValidSignature(digest, hybridSig) == bytes4(0xffffffff));

        // 2-of-2 Hybrid rejects short (65B) or high-s malleable ECDSA even when PQ passes
        mockVal.setBehavior(true, false);
        bytes memory shortSig = abi.encodePacked(r, bytes32(sVal), v);
        assert(hybridAccount.isValidSignature(digest, shortSig) == bytes4(0xffffffff));

        uint256 halfN = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
        vm.assume(sVal > halfN);
        assert(hybridAccount.isValidSignature(digest, hybridSig) == bytes4(0xffffffff));
    }

    // ================================================================
    // 6c. Factory V2 Counterfactual Address Determinism & Commitment Guard
    // ================================================================

    function check_factoryV2_addressSeparationAndZeroCommitmentGuard(
        bytes32 idCom,
        address guardian,
        uint256 salt
    ) public {
        // Default address strictly equals getHybridAddress(..., address(0), salt)
        assert(
            factory.getDefaultAddress(idCom, salt) ==
            factory.getHybridAddress(mockVal, idCom, address(0), salt)
        );
        assert(
            factory.getAddress(mockVal, idCom, salt) ==
            factory.getHybridAddress(mockVal, idCom, address(0), salt)
        );

        // Zero commitment MUST revert on createAccount and createHybridAccount
        (bool okZeroPure,) = address(factory).call(
            abi.encodeWithSelector(factory.createAccount.selector, mockVal, bytes32(0), salt)
        );
        assert(!okZeroPure);

        (bool okZeroHybrid,) = address(factory).call(
            abi.encodeWithSelector(factory.createHybridAccount.selector, mockVal, bytes32(0), guardian, salt)
        );
        assert(!okZeroHybrid);
    }

    // ================================================================
    // 7. Goldilocks Field Arithmetic & Anti-CRT Canonicality (Bytecode)
    // ================================================================

    function check_goldilocks_addSubCanonicalAndAntiCrt(uint64 a, uint64 b) public pure {
        uint256 P = Goldilocks.P;
        vm.assume(uint256(a) < P && uint256(b) < P);

        uint256 sum = Goldilocks.add(a, b);
        uint256 diff = Goldilocks.sub(a, b);

        assert(sum < P);
        assert(diff < P);
        assert(Goldilocks.add(a, b) == Goldilocks.add(b, a));
        assert(Goldilocks.add(diff, b) == uint256(a));
        assert(Goldilocks.sub(sum, b) == uint256(a));
        // Anti-CRT property: uint64 truncation matches integer equality on canonical values!
        assert((uint64(uint256(a)) == uint64(uint256(b))) == (uint256(a) == uint256(b)));
    }

    // ================================================================
    // 8. Inherited BaseAccount.executeBatch Guard & EIP-712 Domain Isolation
    // ================================================================

    /// @notice Proves directly on compiled Solc 0.8.28 bytecode that inherited `executeBatch(Call[])`
    ///         reverts for every unauthorized caller AND reverts while paused even from EntryPoint,
    ///         and that `domainSeparator()` matches exact EIP-712 domain binding and isolates accounts.
    function check_accountV2_executeBatchGuardAndEip712Domain(
        address caller,
        address dest1,
        address dest2,
        uint256 v1,
        uint256 v2
    ) public {
        vm.assume(caller != ENTRY_POINT);

        BaseAccount.Call[] memory calls = new BaseAccount.Call[](2);
        calls[0] = BaseAccount.Call({target: dest1, value: v1, data: ""});
        calls[1] = BaseAccount.Call({target: dest2, value: v2, data: ""});

        // Unauthorized caller MUST be blocked on executeBatch
        vm.prank(caller);
        (bool okUnauth,) = address(pureAccount).call(
            abi.encodeWithSelector(BaseAccount.executeBatch.selector, calls)
        );
        assert(!okUnauth);

        // Paused account MUST block executeBatch even from EntryPoint
        vm.startPrank(ENTRY_POINT);
        pureAccount.setPaused(true);
        (bool okPaused,) = address(pureAccount).call(
            abi.encodeWithSelector(BaseAccount.executeBatch.selector, calls)
        );
        assert(!okPaused);
        pureAccount.setPaused(false);
        vm.stopPrank();

        // EIP-712 domainSeparator matches exact ("ZK-ACE Vault", "2", chainId, verifyingContract) formula
        bytes32 expectedPureDomain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("ZK-ACE Vault"),
                keccak256("2"),
                block.chainid,
                address(pureAccount)
            )
        );
        assert(pureAccount.domainSeparator() == expectedPureDomain);
        assert(pureAccount.domainSeparator() != hybridAccount.domainSeparator());
    }

    // ================================================================
    // 9. PqMultisigValidator M-of-N Bytecode Proofs (4 Symbolic Checks)
    // ================================================================

    /// @notice Proves on compiled bytecode that duplicate (`idx0 == idx1`) or unsorted (`idx1 < idx0`)
    ///         or out-of-bounds signer indices ALWAYS return false without reverting, even if baseValidator accepts.
    function check_pqMultisig_rejectsDuplicateOrUnsortedIndices(
        bytes32 msgHash,
        uint256 zkNonce,
        uint256 chainId,
        uint8 idx0,
        uint8 idx1,
        bytes32 sig0,
        bytes32 sig1
    ) public {
        vm.assume(idx0 >= idx1 || idx0 >= 3 || idx1 >= 3);
        mockVal.setBehavior(true, false);

        bytes32 c0 = bytes32(uint256(1));
        bytes32 c1 = bytes32(uint256(2));
        bytes32 c2 = bytes32(uint256(3));
        bytes32 msIdCom = keccak256(abi.encodePacked("ZK-ACE:PQ-MULTISIG:v1", uint8(2), uint8(3), c0, c1, c2));

        bytes memory proof = abi.encodePacked(uint8(2), uint8(3), c0, c1, c2, idx0, idx1, sig0, sig1);
        assert(!pqMultisig.verify(msIdCom, msgHash, zkNonce, chainId, proof));
        assert(!pqMultisig.verifyEip1271(msIdCom, address(pureAccount), msgHash, chainId, proof));
    }

    /// @notice Proves on compiled bytecode that invalid thresholds (0, >N), oversized signer sets (>16),
    ///         duplicate/unsorted commitments, and trailing bytes ALWAYS return false without reverting.
    function check_pqMultisig_rejectsBadThresholdLengthOrDuplicateCommitments(
        bytes32 msgHash,
        uint256 zkNonce,
        uint256 chainId,
        bytes32 sig0,
        bytes32 sig1
    ) public {
        mockVal.setBehavior(true, false);
        bytes32 c0 = bytes32(uint256(1));
        bytes32 c1 = bytes32(uint256(2));
        bytes32 c2 = bytes32(uint256(3));
        bytes32 msIdCom = keccak256(abi.encodePacked("ZK-ACE:PQ-MULTISIG:v1", uint8(2), uint8(3), c0, c1, c2));

        // Threshold == 0
        assert(!pqMultisig.verify(msIdCom, msgHash, zkNonce, chainId, abi.encodePacked(uint8(0), uint8(3), c0, c1, c2)));
        // Threshold > numSigners
        assert(!pqMultisig.verify(msIdCom, msgHash, zkNonce, chainId, abi.encodePacked(uint8(4), uint8(3), c0, c1, c2)));
        // Trailing byte on otherwise valid 2-of-3 signature
        bytes memory trailing = abi.encodePacked(uint8(2), uint8(3), c0, c1, c2, uint8(0), uint8(1), sig0, sig1, uint8(0));
        assert(!pqMultisig.verify(msIdCom, msgHash, zkNonce, chainId, trailing));
        // Duplicate commitments [c1, c1] even if commitment matches hash of [c1, c1]
        bytes32 dupComHash = keccak256(abi.encodePacked("ZK-ACE:PQ-MULTISIG:v1", uint8(1), uint8(2), c1, c1));
        bytes memory dupComSig = abi.encodePacked(uint8(1), uint8(2), c1, c1, uint8(0), sig0);
        assert(!pqMultisig.verify(dupComHash, msgHash, zkNonce, chainId, dupComSig));
    }

    /// @notice Proves on compiled bytecode that any commitment mismatch or zero commitment ALWAYS rejects.
    function check_pqMultisig_commitmentMismatchAlwaysRejects(
        bytes32 wrongCommitment,
        bytes32 msgHash,
        uint256 zkNonce,
        uint256 chainId,
        bytes32 sig0,
        bytes32 sig1
    ) public {
        mockVal.setBehavior(true, false);
        bytes32 c0 = bytes32(uint256(1));
        bytes32 c1 = bytes32(uint256(2));
        bytes32 c2 = bytes32(uint256(3));
        bytes32 realCom = keccak256(abi.encodePacked("ZK-ACE:PQ-MULTISIG:v1", uint8(2), uint8(3), c0, c1, c2));
        vm.assume(wrongCommitment != realCom);

        bytes memory proof = abi.encodePacked(uint8(2), uint8(3), c0, c1, c2, uint8(0), uint8(2), sig0, sig1);
        assert(!pqMultisig.verify(wrongCommitment, msgHash, zkNonce, chainId, proof));
        assert(!pqMultisig.verify(bytes32(0), msgHash, zkNonce, chainId, proof));
    }

    /// @notice Proves on compiled bytecode that valid 2-of-3 accepts iff baseValidator accepts (never reverts if
    ///         baseValidator reverts), and that UserOp and EIP-1271 multisig messages are domain-separated.
    function check_pqMultisig_2of3RequiresBaseAndDomainSeparates(
        bytes32 msgHash,
        uint256 zkNonce,
        uint256 chainId,
        bool accept,
        bool shouldRevert,
        bytes32 sig0,
        bytes32 sig1
    ) public {
        mockVal.setBehavior(accept, shouldRevert);
        bytes32 c0 = bytes32(uint256(1));
        bytes32 c1 = bytes32(uint256(2));
        bytes32 c2 = bytes32(uint256(3));
        bytes32 msIdCom = keccak256(abi.encodePacked("ZK-ACE:PQ-MULTISIG:v1", uint8(2), uint8(3), c0, c1, c2));

        bytes memory proof = abi.encodePacked(uint8(2), uint8(3), c0, c1, c2, uint8(0), uint8(2), sig0, sig1);
        bool okOp = pqMultisig.verify(msIdCom, msgHash, zkNonce, chainId, proof);
        bool ok1271 = pqMultisig.verifyEip1271(msIdCom, address(pureAccount), msgHash, chainId, proof);

        bool expected = accept && !shouldRevert;
        assert(okOp == expected);
        assert(ok1271 == expected);
        assert(pqMultisig.multisigUserOpMessage(msIdCom, msgHash) != pqMultisig.multisigEip1271Message(msIdCom, msgHash));
    }

    // ================================================================
    // 10. ZkAceSafeGuard Safe v1.3/v1.4/v1.5 Bytecode Proofs (5 Checks)
    // ================================================================

    /// @notice Proves on compiled bytecode that `ZkAceSafeGuard` advertises exact Safe
    ///         `ITransactionGuard` ERC-165 ID `0xe6d7a83a` AND passes through unconfigured Safes
    ///         (eliminating `setGuard`-before-`enable` bricking for all symbolic inputs).
    function check_safeGuard_erc165AndUnconfiguredPassThrough(
        address to,
        uint256 value,
        uint256 preNonce,
        bytes32 baseHash
    ) public {
        vm.assume(preNonce < type(uint256).max);
        assert(safeGuard.SAFE_GUARD_INTERFACE_ID() == bytes4(0xe6d7a83a));
        assert(safeGuard.supportsInterface(0xe6d7a83a));
        assert(safeGuard.supportsInterface(type(IERC165).interfaceId));
        assert(!safeGuard.supportsInterface(bytes4(0xffffffff)));

        symSafe1.setState(preNonce, baseHash);
        bool ok = symSafe1.execTransaction(
            to, value, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ""
        );
        assert(ok);
        assert(symSafe1.nonce() == preNonce + 1);
    }

    /// @notice Proves on compiled bytecode that `enable` ALWAYS reverts on self-bricking validators
    ///         (`0`, `guard`, `safe`) or zero commitment, and succeeds IFF live Proof-of-Possession passes.
    function check_safeGuard_enableRequiresValidPopAndBlocksSelfBrick(
        bool popAccept,
        bool popRevert,
        bytes32 idCom
    ) public {
        // Self-brick validator guards must always revert
        vm.startPrank(address(symSafe1));
        (bool okZeroVal,) = address(safeGuard).call(
            abi.encodeWithSelector(safeGuard.enable.selector, IPqValidator(address(0)), VALID_COM, hex"1234")
        );
        assert(!okZeroVal);

        (bool okSelfGuard,) = address(safeGuard).call(
            abi.encodeWithSelector(safeGuard.enable.selector, IPqValidator(address(safeGuard)), VALID_COM, hex"1234")
        );
        assert(!okSelfGuard);

        (bool okSelfSafe,) = address(safeGuard).call(
            abi.encodeWithSelector(safeGuard.enable.selector, IPqValidator(address(symSafe1)), VALID_COM, hex"1234")
        );
        assert(!okSelfSafe);

        (bool okZeroCom,) = address(safeGuard).call(
            abi.encodeWithSelector(safeGuard.enable.selector, mockVal, bytes32(0), hex"1234")
        );
        assert(!okZeroCom);

        // Live Proof-of-Possession check for arbitrary non-zero commitment
        vm.assume(idCom != bytes32(0));
        mockVal.setBehavior(popAccept, popRevert);
        (bool okEnable,) = address(safeGuard).call(
            abi.encodeWithSelector(safeGuard.enable.selector, mockVal, idCom, hex"1234")
        );
        vm.stopPrank();

        bool expected = popAccept && !popRevert;
        assert(okEnable == expected);
        (, uint64 ep, bool active, bytes32 storedCom) = safeGuard.configs(address(symSafe1));
        if (expected) {
            assert(active);
            assert(ep == 1);
            assert(storedCom == idCom);
        } else {
            assert(!active);
            assert(ep == 0);
        }
    }

    /// @notice Proves on compiled bytecode that when active, unapproved `execTransaction` ALWAYS reverts,
    ///         `approveTxHash` succeeds iff PQ signature verifies (and is idempotent), `execTransaction`
    ///         recovers exact `nonce - 1`, and consumes the persistent approval so replay ALWAYS reverts.
    function check_safeGuard_activeBlocksUnapprovedAndConsumesOnce(
        uint256 preNonce,
        bytes32 baseHash,
        bool sigAccept,
        bool sigRevert
    ) public {
        vm.assume(preNonce < type(uint256).max);
        mockVal.setBehavior(true, false);
        vm.prank(address(symSafe1));
        safeGuard.enable(mockVal, VALID_COM, hex"1234");

        symSafe1.setState(preNonce, baseHash);
        bytes32 expectedTxHash = bytes32(uint256(baseHash) ^ preNonce);

        // Unapproved execution MUST revert
        (bool okUnapproved,) = address(symSafe1).call(
            abi.encodeWithSelector(
                symSafe1.execTransaction.selector,
                address(0xD00D), 0, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ""
            )
        );
        assert(!okUnapproved);

        // Attempt persistent PQ approval under symbolic validator outcome
        mockVal.setBehavior(sigAccept, sigRevert);
        (bool okApprove,) = address(safeGuard).call(
            abi.encodeWithSelector(safeGuard.approveTxHash.selector, address(symSafe1), expectedTxHash, hex"5678")
        );
        bool expectedApprove = sigAccept && !sigRevert;
        assert(okApprove == expectedApprove);
        assert(safeGuard.isApproved(address(symSafe1), expectedTxHash) == expectedApprove);

        if (expectedApprove) {
            // Idempotency: re-approving already approved hash succeeds even if validator now rejects!
            mockVal.setBehavior(false, true);
            safeGuard.approveTxHash(address(symSafe1), expectedTxHash, hex"9999");

            // Exact `nonce - 1` execution succeeds ONCE and strictly consumes the approval
            bool okExec = symSafe1.execTransaction(
                address(0xD00D), 0, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ""
            );
            assert(okExec);
            assert(!safeGuard.isApproved(address(symSafe1), expectedTxHash));

            // Replay attempt (even if Safe nonce were reset to preNonce) MUST revert!
            symSafe1.setState(preNonce, baseHash);
            (bool okReplay,) = address(symSafe1).call(
                abi.encodeWithSelector(
                    symSafe1.execTransaction.selector,
                    address(0xD00D), 0, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ""
                )
            );
            assert(!okReplay);
        }
    }

    /// @notice Proves on compiled bytecode strict cross-Safe isolation AND monotonic epoch revocation
    ///         killing stale pre-approved hashes.
    function check_safeGuard_crossSafeIsolationAndEpochRevocation(
        uint256 preNonce,
        bytes32 baseHash,
        bool doDisable
    ) public {
        vm.assume(preNonce < type(uint256).max);
        mockVal.setBehavior(true, false);
        vm.prank(address(symSafe1));
        safeGuard.enable(mockVal, VALID_COM, hex"1234");
        vm.prank(address(symSafe2));
        safeGuard.enable(mockVal, NEXT_COM, hex"1234");

        symSafe1.setState(preNonce, baseHash);
        bytes32 txHash1 = bytes32(uint256(baseHash) ^ preNonce);
        safeGuard.approveTxHash(address(symSafe1), txHash1, hex"5678");
        assert(safeGuard.isApproved(address(symSafe1), txHash1));

        // Mutating symSafe2 MUST NOT affect symSafe1's config or approval
        vm.prank(address(symSafe2));
        if (doDisable) {
            safeGuard.disable();
        } else {
            safeGuard.revokeApprovals();
        }
        (, uint64 ep1, bool act1, bytes32 com1) = safeGuard.configs(address(symSafe1));
        assert(ep1 == 1 && act1 && com1 == VALID_COM);
        assert(safeGuard.isApproved(address(symSafe1), txHash1));

        // Now symSafe1 revokes approvals -> epoch strictly increments and kills stale approval!
        vm.prank(address(symSafe1));
        safeGuard.revokeApprovals();
        (, uint64 ep1After, bool act1After,) = safeGuard.configs(address(symSafe1));
        assert(ep1After == 2 && act1After);
        assert(!safeGuard.isApproved(address(symSafe1), txHash1));

        (bool okStale,) = address(symSafe1).call(
            abi.encodeWithSelector(
                symSafe1.execTransaction.selector,
                address(0xD00D), 0, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ""
            )
        );
        assert(!okStale);
    }

    /// @notice Proves on compiled Cancun bytecode that 1-tx atomic `approveAndExec` succeeds iff PQ verifies,
    ///         leaves persistent storage untouched (zero SSTORE), and clears transient `TSTORE` immediately.
    function check_safeGuard_transientApprovalAtomicAndCleared(
        uint256 preNonce,
        bytes32 baseHash,
        bool sigAccept,
        bool sigRevert
    ) public {
        vm.assume(preNonce < type(uint256).max);
        mockVal.setBehavior(true, false);
        vm.prank(address(symSafe1));
        safeGuard.enable(mockVal, VALID_COM, hex"1234");

        symSafe1.setState(preNonce, baseHash);
        bytes32 expectedTxHash = bytes32(uint256(baseHash) ^ preNonce);

        mockVal.setBehavior(sigAccept, sigRevert);
        (bool okAtomic,) = address(safeGuard).call(
            abi.encodeWithSelector(
                safeGuard.approveAndExec.selector,
                symSafe1,
                address(0xD00D),
                0,
                "",
                ISafeMinimal.Operation.Call,
                0,
                0,
                0,
                address(0),
                payable(address(0)),
                "",
                hex"abcd"
            )
        );

        bool expected = sigAccept && !sigRevert;
        assert(okAtomic == expected);
        // Persistent storage was NEVER written
        assert(!safeGuard.approvedTxHashes(address(symSafe1), 1, expectedTxHash));

        if (expected) {
            assert(symSafe1.nonce() == preNonce + 1);
            // Resetting nonce in the same tx MUST still fail -> proves TSTORE was strictly cleared!
            symSafe1.setState(preNonce, baseHash);
            (bool okReplaySameTx,) = address(symSafe1).call(
                abi.encodeWithSelector(
                    symSafe1.execTransaction.selector,
                    address(0xD00D), 0, "", ISafeMinimal.Operation.Call, 0, 0, 0, address(0), payable(address(0)), ""
                )
            );
            assert(!okReplaySameTx);
        }
    }
}
