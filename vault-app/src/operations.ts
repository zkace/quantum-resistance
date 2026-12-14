import { getAddress, isAddress, keccak256, toHex, type Address, type Hex } from 'viem';
import {
  ACCOUNT_RUNTIME_HASH, buildMultisigConfig, isValidSphincsCommitment,
  validatorForScheme, ZERO_ADDRESS, type Scheme,
} from './chains';

export function recoveryAddress(value: string): Address | undefined {
  if (!value.trim()) return;
  if (!isAddress(value.trim()) || value.trim() === ZERO_ADDRESS) throw new Error('Enter a valid deployed vault address.');
  return getAddress(value.trim());
}

export function checkAccountCode(code: Hex | undefined, existingOnly: boolean) {
  if (!code || code === '0x') {
    if (existingOnly) throw new Error('No deployed vault here. Select the network where the original vault is deployed.');
    return false;
  }
  if (keccak256(code) !== ACCOUNT_RUNTIME_HASH) throw new Error('Unexpected vault bytecode on this network.');
  return true;
}

export function activeScheme(validator: Address): Scheme {
  for (const scheme of ['sphincs-c7', 'stark-v2', 'pq-multisig'] as const) {
    if (validator.toLowerCase() === validatorForScheme(scheme).toLowerCase()) return scheme;
  }
  throw new Error('The active validator requires a compatible external client.');
}

export function checkIdentity(s: {
  scheme: Scheme; watchOnly: boolean; idCom: Hex; sphincsCom: Hex; starkCom: Hex | null;
  multisig?: { threshold: number; sortedSigners: Hex[] };
}) {
  const local = s.scheme === 'pq-multisig'
    ? s.multisig && buildMultisigConfig(s.multisig.threshold, s.multisig.sortedSigners).multisigIdCom
    : s.scheme === 'sphincs-c7' ? (!s.multisig && s.sphincsCom) : (!s.watchOnly && s.starkCom);
  if (!local || local.toLowerCase() !== s.idCom.toLowerCase()) {
    throw new Error('Active identity differs. Lock and import the original vault address with the current phrase or public signer configuration.');
  }
}

export function rotationCommitment(scheme: Scheme, input: string, threshold: number): Hex {
  if (scheme === 'pq-multisig') {
    const signers = input.split(/[\r\n,]+/).map(v => v.trim()).filter(Boolean);
    return buildMultisigConfig(threshold, signers).multisigIdCom;
  }
  const com = input.trim() as Hex;
  if (scheme !== 'sphincs-c7' || !isValidSphincsCommitment(com)) {
    throw new Error('Enter a valid offline SPHINCS commitment.');
  }
  return com;
}

export interface PaymasterSponsorship {
  paymaster: Address;
  paymasterData: Hex;
  paymasterVerificationGasLimit: bigint;
  paymasterPostOpGasLimit: bigint;
  isFinal: boolean;
  callGasLimit?: bigint;
  preVerificationGas?: bigint;
  verificationGasLimit?: bigint;
}

export function parsePaymasterResponse(
  raw: Record<string, unknown> | null | undefined, final: boolean, prior?: PaymasterSponsorship,
): PaymasterSponsorship {
  const address = raw?.paymaster ?? prior?.paymaster;
  const data = raw?.paymasterData;
  if (!raw || typeof address !== 'string' || !isAddress(address) || address === ZERO_ADDRESS ||
      typeof data !== 'string' || !/^0x([0-9a-f]{2})*$/i.test(data) ||
      (prior && getAddress(address) !== prior.paymaster) || (final && raw.isFinal === false)) {
    throw new Error('Sponsorship unavailable or changed. Review the paymaster in Settings before retrying.');
  }
  function gas(input: unknown, fallback: bigint) {
    if (input == null) return fallback;
    if ((typeof input === 'number' && !Number.isSafeInteger(input)) ||
        !['string', 'number', 'bigint'].includes(typeof input) || !/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(String(input))) {
      throw new Error('Invalid paymaster gas limit.');
    }
    const n = BigInt(String(input));
    if (n < 0n || n >= 1n << 128n) throw new Error('Invalid paymaster gas limit.');
    return n;
  }
  return {
    paymaster: getAddress(address),
    paymasterData: data as Hex,
    paymasterVerificationGasLimit: gas(raw.paymasterVerificationGasLimit, prior?.paymasterVerificationGasLimit ?? 100_000n),
    paymasterPostOpGasLimit: gas(raw.paymasterPostOpGasLimit, prior?.paymasterPostOpGasLimit ?? 50_000n),
    isFinal: final || raw.isFinal === true,
    ...(raw.callGasLimit != null ? { callGasLimit: gas(raw.callGasLimit, 0n) } : {}),
    ...(raw.verificationGasLimit != null ? { verificationGasLimit: gas(raw.verificationGasLimit, 0n) } : {}),
    ...(raw.preVerificationGas != null ? { preVerificationGas: gas(raw.preVerificationGas, 0n) } : {}),
  };
}

export function sponsorshipFields(p: PaymasterSponsorship) {
  return {
    paymaster: p.paymaster, paymasterData: p.paymasterData,
    paymasterVerificationGasLimit: toHex(p.paymasterVerificationGasLimit),
    paymasterPostOpGasLimit: toHex(p.paymasterPostOpGasLimit),
  };
}

const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP256K1_HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;

/**
 * Validates 65-byte ECDSA guardian signature format, EIP-2 low-s canonicality
 * (matching OpenZeppelin ECDSA.tryRecoverCalldata in ZkAceAccountV2.sol), and
 * normalizes v in {0, 1} -> {27, 28}.
 */
export function normalizeGuardianSignature(sig: Hex): Hex {
  if (!sig || !/^0x[0-9a-fA-F]{130}$/.test(sig)) {
    throw new Error('Guardian wallet returned an invalid ECDSA signature (expected 65 bytes).');
  }
  const r = BigInt('0x' + sig.slice(2, 66));
  const s = BigInt('0x' + sig.slice(66, 130));
  const v = parseInt(sig.slice(130, 132), 16);
  if (r === 0n || r >= SECP256K1_N) {
    throw new Error('Invalid guardian signature r value.');
  }
  if (s === 0n || s > SECP256K1_HALF_N) {
    throw new Error('Guardian signature has invalid or high-s value (EIP-2 malleable). Re-sign with a compliant wallet.');
  }
  if (![0, 1, 27, 28].includes(v)) {
    throw new Error('Invalid guardian recovery byte.');
  }
  return (sig.slice(0, -2) + (v < 2 ? v + 27 : v).toString(16)) as Hex;
}

/**
 * Checks outer transaction receipt status for inclusion evidence.
 * Omitted status is allowed; present status must parse numerically to 1n
 * (accepts '0x1', '0x01', '1', 1; rejects '0x0', '0x00', 0, '0x2', malformed values).
 */
export function isSuccessReceiptStatus(status: unknown): boolean {
  if (status === undefined) return true;
  if (typeof status === 'number') return Number.isSafeInteger(status) && status === 1;
  if (typeof status === 'bigint') return status === 1n;
  if (typeof status === 'string') {
    const trimmed = status.trim();
    if (!/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(trimmed)) return false;
    try {
      return BigInt(trimmed) === 1n;
    } catch {
      return false;
    }
  }
  return false;
}

export function estimatedGas(value: unknown, scale: bigint) {
  if ((typeof value !== 'string' || !/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(value)) &&
      !(typeof value === 'number' && Number.isSafeInteger(value))) {
    throw new Error('Invalid gas estimate.');
  }
  const gas = (BigInt(String(value)) * scale) / 100n;
  if (gas <= 0n || gas >= 1n << 128n) throw new Error('Gas estimate outside supported range.');
  return gas;
}

export type OpReceipt = {
  userOpHash?: Hex;
  sender?: Address;
  entryPoint?: Address;
  success?: boolean;
  receipt?: { transactionHash?: Hex; status?: Hex | string | number };
};
export class PendingOperation extends Error {
  constructor(readonly hash: Hex, detail = '') {
    super('Confirmation pending for UserOp ' + hash + '. Check its status before retrying.' + detail);
  }
}

export class RevertedOperation extends Error {}

export class SessionChangedError extends Error {
  constructor(message = 'Vault or network changed. Start again.') {
    super(message);
    this.name = 'SessionChangedError';
  }
}

export async function confirmOperation(
  hash: Hex, read: () => Promise<OpReceipt | null>, attempts = 30,
  pause?: () => Promise<void>, signal?: AbortSignal,
  expected?: { sender?: Address; entryPoint: Address },
) {
  const started = Date.now();
  if (!/^0x[0-9a-f]{64}$/i.test(hash)) throw new Error('Expected a 32-byte UserOp hash.');
  let failedReads = 0;
  let incomplete = false;
  for (let i = 0; i < attempts && Date.now() - started < 60_000; i++) {
    if (signal?.aborted) break;
    if (i > 0) {
      if (pause) await pause();
      else await new Promise<void>(resolve => {
        const finish = () => {
          clearTimeout(timer);
          signal?.removeEventListener('abort', finish);
          resolve();
        };
        const timer = setTimeout(finish, 2000);
        signal?.addEventListener('abort', finish, { once: true });
      });
    }
    if (signal?.aborted) break;
    let result;
    try {
      result = await read();
    } catch (error) {
      if (error instanceof SessionChangedError) throw error;
      if (signal?.aborted || ++failedReads >= 3) break;
      continue;
    }
    if (signal?.aborted) break;
    if (!result) continue;
    incomplete = true;
    if (expected && (['entryPoint', 'sender'] as const).some(key => {
      const value = result[key];
      return value !== undefined && (typeof value !== 'string' || !isAddress(value, { strict: false }) ||
        (expected[key] && value.toLowerCase() !== expected[key].toLowerCase()));
    })) continue;
    if (typeof result.userOpHash !== 'string' || result.userOpHash.toLowerCase() !== hash.toLowerCase()) continue;
    // A reverted or unparseable outer bundle cannot establish inclusion of this UserOp.
    if (!isSuccessReceiptStatus(result.receipt?.status)) {
      throw new PendingOperation(hash, ' Bundle status failed or was invalid. Individual execution remains unconfirmed.');
    }
    const txHash = result.receipt?.transactionHash;
    if (typeof txHash !== 'string' || !/^0x[0-9a-f]{64}$/i.test(txHash)) continue;
    if (result.success === false) throw new RevertedOperation('UserOp reverted on-chain (tx ' + txHash + ')');
    if (result.success === true) {
      return { txHash, userOpHash: hash };
    }
  }
  throw new PendingOperation(hash, incomplete ? ' Incomplete or conflicting receipt. Bundle status alone cannot confirm a UserOp.' : failedReads ? ' The bundler could not report a receipt.' : '');
}
