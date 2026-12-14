// ============================================================
// ZK-ACE v2 — Strict Fail-Closed On-Chain Deployment Readiness
// ============================================================
//
// Verifies EntryPoint v0.7, its SenderCreator, universal CREATE2 deployer, ZkAceAccountFactoryV2
// (exact runtime bytecode hash + immutable constructor wiring), SphincsC7Validator,
// and StarkVerifierV2 by read-only RPC per chain.
//
// FAIL-CLOSED INVARIANT:
//   Any missing contract, bytecode mismatch, wrong immutable, wrong chainId,
//   or RPC failure forces `depositsEnabled = false`, hiding deposit addresses,
//   blocking QR rendering, and disabling Receive/Send/Security UserOp actions.

import { getAddress, keccak256, type Address, type Hex } from 'viem';
import {
  CREATE2_DEPLOYER,
  ENTRY_POINT_V07,
  SENDER_CREATOR_V07,
  EXPECTED_CODE_HASHES,
  FACTORY_V2_ABI,
  V2_CONTRACTS,
  type Scheme,
} from './chains';

export type ReadinessStatus = 'checking' | 'verified' | 'preview-only';

export interface ContractCheckResult {
  address: Address;
  expectedCodeHash: Hex;
  observedCodeHash: Hex | null;
  hasCode: boolean;
  bytecodeMatched: boolean;
}

export interface ChainReadinessReport {
  status: ReadinessStatus;
  chainIdExpected: number;
  chainIdObserved: number | null;
  chainIdMatched: boolean;
  entryPoint: ContractCheckResult;
  senderCreator: ContractCheckResult;
  create2Deployer: ContractCheckResult;
  factoryV2: ContractCheckResult;
  factoryImmutablesVerified: boolean;
  sphincsC7Validator: ContractCheckResult;
  starkVerifierV2: ContractCheckResult;
  pqMultisigValidator: ContractCheckResult;
  schemeVerified: Record<Scheme, boolean>;
  reasons: string[];
  rpcError: string | null;
}

export interface VaultAccessPolicy {
  depositsEnabled: boolean;
  canDisplayDepositAddress: boolean;
  canRenderQr: boolean;
  canReceive: boolean;
  canSend: boolean;
  canExecuteSecurityTx: boolean;
  modeLabel: string;
  blockReason: string;
}

export interface ReadOnlyRpcClient {
  getChainId: () => Promise<number>;
  getCode: (args: { address: Address }) => Promise<Hex | undefined>;
  readContract: (args: {
    address: Address;
    abi: typeof FACTORY_V2_ABI;
    functionName: 'entryPoint' | 'defaultValidator';
  }) => Promise<Address>;
}

function emptyCheck(address: Address, expectedCodeHash: Hex): ContractCheckResult {
  return {
    address,
    expectedCodeHash,
    observedCodeHash: null,
    hasCode: false,
    bytecodeMatched: false,
  };
}

export function createCheckingReadiness(chainIdExpected: number): ChainReadinessReport {
  return {
    status: 'checking',
    chainIdExpected,
    chainIdObserved: null,
    chainIdMatched: false,
    senderCreator: emptyCheck(SENDER_CREATOR_V07, EXPECTED_CODE_HASHES.senderCreatorV07),
    entryPoint: emptyCheck(ENTRY_POINT_V07, EXPECTED_CODE_HASHES.entryPointV07),
    create2Deployer: emptyCheck(CREATE2_DEPLOYER, EXPECTED_CODE_HASHES.create2Deployer),
    factoryV2: emptyCheck(V2_CONTRACTS.factoryV2, EXPECTED_CODE_HASHES.factoryV2),
    factoryImmutablesVerified: false,
    sphincsC7Validator: emptyCheck(V2_CONTRACTS.sphincsC7Validator, EXPECTED_CODE_HASHES.sphincsC7Validator),
    starkVerifierV2: emptyCheck(V2_CONTRACTS.starkVerifierV2, EXPECTED_CODE_HASHES.starkVerifierV2),
    pqMultisigValidator: emptyCheck(V2_CONTRACTS.pqMultisigValidator, EXPECTED_CODE_HASHES.pqMultisigValidator),
    schemeVerified: {
      'sphincs-c7': false,
      'stark-v2': false,
      'pq-multisig': false,
    },
    reasons: ['Verifying on-chain contract bytecode via read-only RPC...'],
    rpcError: null,
  };
}

function checkBytecode(address: Address, expectedCodeHash: Hex, code: Hex | undefined): ContractCheckResult {
  const hasCode = Boolean(code && code !== '0x' && code.length > 2);
  if (!hasCode || !code) {
    return emptyCheck(address, expectedCodeHash);
  }
  const observedCodeHash = keccak256(code);
  return {
    address,
    expectedCodeHash,
    observedCodeHash,
    hasCode: true,
    bytecodeMatched: observedCodeHash.toLowerCase() === expectedCodeHash.toLowerCase(),
  };
}

export async function verifyChainReadiness(
  client: ReadOnlyRpcClient,
  chainIdExpected: number,
): Promise<ChainReadinessReport> {
  const report = createCheckingReadiness(chainIdExpected);
  const reasons: string[] = [];

  try {
    const chainIdObserved = Number(await client.getChainId());
    report.chainIdObserved = chainIdObserved;
    report.chainIdMatched = chainIdObserved === chainIdExpected;
    if (!report.chainIdMatched) {
      reasons.push(`RPC chainId mismatch: expected ${chainIdExpected}, observed ${chainIdObserved}.`);
      report.status = 'preview-only';
      report.reasons = reasons;
      return report;
    }

    const [epCode, scCode, c2Code, facCode, sphincsCode, starkCode, multisigCode] = await Promise.all([
      client.getCode({ address: ENTRY_POINT_V07 }),
      client.getCode({ address: SENDER_CREATOR_V07 }),
      client.getCode({ address: CREATE2_DEPLOYER }),
      client.getCode({ address: V2_CONTRACTS.factoryV2 }),
      client.getCode({ address: V2_CONTRACTS.sphincsC7Validator }),
      client.getCode({ address: V2_CONTRACTS.starkVerifierV2 }),
      client.getCode({ address: V2_CONTRACTS.pqMultisigValidator }),
    ]);

    report.senderCreator = checkBytecode(SENDER_CREATOR_V07, EXPECTED_CODE_HASHES.senderCreatorV07, scCode);
    report.entryPoint = checkBytecode(ENTRY_POINT_V07, EXPECTED_CODE_HASHES.entryPointV07, epCode);
    report.create2Deployer = checkBytecode(CREATE2_DEPLOYER, EXPECTED_CODE_HASHES.create2Deployer, c2Code);
    report.factoryV2 = checkBytecode(V2_CONTRACTS.factoryV2, EXPECTED_CODE_HASHES.factoryV2, facCode);
    report.sphincsC7Validator = checkBytecode(
      V2_CONTRACTS.sphincsC7Validator,
      EXPECTED_CODE_HASHES.sphincsC7Validator,
      sphincsCode,
    );
    report.starkVerifierV2 = checkBytecode(
      V2_CONTRACTS.starkVerifierV2,
      EXPECTED_CODE_HASHES.starkVerifierV2,
      starkCode,
    );
    report.pqMultisigValidator = checkBytecode(
      V2_CONTRACTS.pqMultisigValidator,
      EXPECTED_CODE_HASHES.pqMultisigValidator,
      multisigCode,
    );

    if (!report.entryPoint.bytecodeMatched) {
      reasons.push(
        report.entryPoint.hasCode
          ? 'EntryPoint v0.7 bytecode hash mismatch.'
          : 'EntryPoint v0.7 not deployed on this chain.',
      );
    }

    if (!report.senderCreator.bytecodeMatched) {
      reasons.push(report.senderCreator.hasCode ? 'SenderCreator runtime mismatch.' : 'EntryPoint SenderCreator is missing.');
    }
    if (!report.create2Deployer.bytecodeMatched) {
      reasons.push(
        report.create2Deployer.hasCode
          ? 'Universal CREATE2 deployer bytecode hash mismatch.'
          : 'Universal CREATE2 deployer missing on this chain.',
      );
    }

    if (!report.factoryV2.bytecodeMatched) {
      reasons.push(
        report.factoryV2.hasCode
          ? 'ZkAceAccountFactoryV2 bytecode hash mismatch.'
          : 'ZkAceAccountFactoryV2 is not deployed on this chain.',
      );
    } else {
      // Cross-check factory immutables via read-only eth_call
      try {
        const [epAddr, defValAddr] = await Promise.all([
          client.readContract({
            address: V2_CONTRACTS.factoryV2,
            abi: FACTORY_V2_ABI,
            functionName: 'entryPoint',
          }),
          client.readContract({
            address: V2_CONTRACTS.factoryV2,
            abi: FACTORY_V2_ABI,
            functionName: 'defaultValidator',
          }),
        ]);
        const epMatch = getAddress(epAddr).toLowerCase() === ENTRY_POINT_V07.toLowerCase();
        const valMatch =
          getAddress(defValAddr).toLowerCase() === V2_CONTRACTS.sphincsC7Validator.toLowerCase();
        report.factoryImmutablesVerified = epMatch && valMatch;
        if (!report.factoryImmutablesVerified) {
          reasons.push('ZkAceAccountFactoryV2 immutables do not match expected EntryPoint/Validator.');
        }
      } catch {
        report.factoryImmutablesVerified = false;
        reasons.push('Failed to read ZkAceAccountFactoryV2 immutable state.');
      }
    }

    if (!report.sphincsC7Validator.bytecodeMatched) {
      reasons.push(
        report.sphincsC7Validator.hasCode
          ? 'SphincsC7Validator bytecode hash mismatch.'
          : 'SphincsC7Validator is not deployed on this chain.',
      );
    }

    if (!report.starkVerifierV2.bytecodeMatched) {
      reasons.push(
        report.starkVerifierV2.hasCode
          ? 'StarkVerifierV2 bytecode hash mismatch.'
          : 'StarkVerifierV2 is not deployed on this chain.',
      );
    }

    if (!report.pqMultisigValidator.bytecodeMatched) {
      reasons.push(
        report.pqMultisigValidator.hasCode
          ? 'PqMultisigValidator bytecode hash mismatch.'
          : 'PqMultisigValidator is not deployed on this chain.',
      );
    }

    const coreReady =
      report.chainIdMatched &&
      report.entryPoint.bytecodeMatched &&
      report.senderCreator.bytecodeMatched &&
      report.create2Deployer.bytecodeMatched &&
      report.factoryV2.bytecodeMatched &&
      report.factoryImmutablesVerified;

    report.schemeVerified = {
      'sphincs-c7': coreReady && report.sphincsC7Validator.bytecodeMatched,
      'stark-v2': coreReady && report.starkVerifierV2.bytecodeMatched,
      'pq-multisig':
        coreReady &&
        report.sphincsC7Validator.bytecodeMatched &&
        report.pqMultisigValidator.bytecodeMatched,
    };

    const anySchemeVerified =
      report.schemeVerified['sphincs-c7'] ||
      report.schemeVerified['stark-v2'] ||
      report.schemeVerified['pq-multisig'];

    report.status = anySchemeVerified ? 'verified' : 'preview-only';
    report.reasons = reasons;
    return report;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    report.status = 'preview-only';
    report.rpcError = msg;
    report.schemeVerified = { 'sphincs-c7': false, 'stark-v2': false, 'pq-multisig': false };
    report.reasons = ['Read-only verification failed. Retry or check the RPC settings.'];
    return report;
  }
}

/**
 * Explicit pre-audit release gate — independent of on-chain bytecode matching.
 * Because Nick's CREATE2 deployer is permissionless, any third party could deploy
 * matching v2 bytecode on a public mainnet prior to external audit sign-off.
 * Public mainnets therefore stay fail-closed unless built with
 * `VITE_ALLOW_LIVE_DEPOSITS=true` after independent audit sign-off (loopback
 * developer simulations remain testable with local services).
 */
export const PUBLIC_LIVE_RELEASE_ENABLED: boolean =
  typeof import.meta !== 'undefined' &&
  (import.meta as { env?: Record<string, string | undefined> }).env?.VITE_ALLOW_LIVE_DEPOSITS === 'true';

export interface PolicyOptions {
  /** Override build-time release gate (defaults to `PUBLIC_LIVE_RELEASE_ENABLED`). */
  releaseEnabled?: boolean;
  /** True only after confirming a development client and loopback endpoints (`127.0.0.1` / `localhost`). */
  isLocalRpc?: boolean;
}

/**
 * Computes strict fail-closed UI permissions for the selected chain and validator scheme.
 * NEVER allows displaying a deposit address, rendering a QR code, or executing UserOps
 * unless exact runtime bytecode verification succeeded for the factory, EntryPoint v0.7,
 * universal CREATE2 deployer, and the active validator — AND either the explicit post-audit
 * release gate is enabled or the user is connected to a local loopback fork RPC.
 */
export function getVaultAccessPolicy(
  readiness: ChainReadinessReport,
  scheme: Scheme,
  chainName: string,
  options: PolicyOptions = {},
): VaultAccessPolicy {
  if (readiness.status === 'checking') {
    return {
      depositsEnabled: false,
      canDisplayDepositAddress: false,
      canRenderQr: false,
      canReceive: false,
      canSend: false,
      canExecuteSecurityTx: false,
      modeLabel: 'Verifying RPC...',
      blockReason: `Checking on-chain v2 contract bytecode on ${chainName}. Deposit address, QR code, and transactions stay disabled until verification succeeds.`,
    };
  }

  const verifiedForScheme =
    readiness.status === 'verified' && readiness.schemeVerified[scheme] === true;

  if (!verifiedForScheme) {
    const detail = readiness.reasons[0] || `ZK-ACE v2 contracts are not verified on ${chainName}.`;
    return {
      depositsEnabled: false,
      canDisplayDepositAddress: false,
      canRenderQr: false,
      canReceive: false,
      canSend: false,
      canExecuteSecurityTx: false,
      modeLabel: 'Preview Only — Deposits Disabled',
      blockReason: `Preview only on ${chainName}: ${detail} Do NOT send real funds; deposit address, QR code, Receive, and Send are disabled.`,
    };
  }

  const releaseEnabled = options.releaseEnabled ?? PUBLIC_LIVE_RELEASE_ENABLED;
  if (!releaseEnabled && !options.isLocalRpc) {
    return {
      depositsEnabled: false,
      canDisplayDepositAddress: false,
      canRenderQr: false,
      canReceive: false,
      canSend: false,
      canExecuteSecurityTx: false,
      modeLabel: 'Preview Only — Pre-Audit Gate Active',
      blockReason: `Pre-audit safety lock active on ${chainName}: matching bytecode was observed, but public mainnet deposits stay disabled until independent external audit sign-off and release activation. Do NOT send real funds.`,
    };
  }

  return {
    depositsEnabled: true,
    canDisplayDepositAddress: true,
    canRenderQr: true,
    canReceive: true,
    canSend: true,
    canExecuteSecurityTx: true,
    modeLabel: options.isLocalRpc && !releaseEnabled ? 'Local Simulation (Preview)' : 'Bytecode Verified',
    blockReason: '',
  };
}
