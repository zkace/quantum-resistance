import { hashMessage, hashTypedData, type Address, type Hex } from 'viem';
import type { ZkAceBundlerClient } from './bundler.js';
import {
  dummySignatureForScheme,
  encodeExecute,
  encodeExecuteBatch,
  ZERO_ADDRESS,
} from './encoding.js';
import type { ZkAcePaymaster } from './paymaster.js';
import type { AccountCall, UserOperationV07, ValidatorScheme } from './types.js';
import { DEFAULT_PRE_VERIFICATION_GAS, DEFAULT_VERIFICATION_GAS } from './userop.js';

export interface Eip1193RequestArgs {
  method: string;
  params?: unknown[] | Record<string, unknown>;
}

export interface Eip6963ProviderInfo {
  uuid: string;
  name: string;
  icon: string;
  rdns: string;
}

export interface ZkAceProviderConfig {
  chainId: bigint;
  account: Address;
  scheme?: ValidatorScheme;
  guardian?: Address;
  authEpoch?: bigint | (() => Promise<bigint>);
  zkNonce?: bigint | (() => Promise<bigint>);
  epNonce?: bigint | (() => Promise<bigint>);
  /** Optional custom dummy signature generator (e.g., for M-of-N PqMultisigValidator gas estimation). */
  dummySignature?: () => Hex;
  /** Computes EntryPoint v0.7 `getUserOpHash(packUserOperation(op))`. */
  getUserOpHash: (op: UserOperationV07) => Promise<Hex>;
  /** Produces the final PQ (or 2-of-2 Hybrid) `userOp.signature` bytes. */
  signUserOp: (ctx: {
    userOp: UserOperationV07;
    userOpHash: Hex;
    zkNonce: bigint;
    authEpoch: bigint;
  }) => Promise<Hex>;
  /** Produces the final EIP-1271 PQ (or 2-of-2 Hybrid) signature bytes. */
  signEip1271: (ctx: { hash: Hex; authEpoch: bigint }) => Promise<Hex>;
  bundler: ZkAceBundlerClient;
  paymaster?: ZkAcePaymaster;
  feeProvider?: () => Promise<{ maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }>;
  factory?: Address | null;
  factoryData?: Hex | null;
  /** Optional fallback handler for read-only JSON-RPC methods (`eth_call`, `eth_getBalance`, etc.). */
  rpcForwarder?: (method: string, params?: unknown[]) => Promise<unknown>;
}

type Listener = (...args: any[]) => void;

const DEFAULT_ZKACE_SVG_ICON =
  'data:image/svg+xml;utf8,' +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#08080E"/><path d="M32 10L50 18v14c0 12-7.5 21.5-18 25C21.5 53.5 14 44 14 32V18L32 10z" fill="none" stroke="#F0A830" stroke-width="4"/></svg>',
  );

/**
 * Standards-compliant EIP-1193 + EIP-5792 (`wallet_sendCalls`) + EIP-6963 Post-Quantum Wallet Provider.
 *
 * Bridges any standard Ethereum dApp (Wagmi, Viem, ethers, Uniswap, Aave, Safe) directly to a
 * `ZkAceAccountV2` ERC-4337 v0.7 smart account — supporting atomic `executeBatch`, ERC-7677 paymasters,
 * and epoch-scoped EIP-1271 post-quantum signatures without third-party relay dependencies.
 */
export class ZkAceEip1193Provider {
  private readonly cfg: ZkAceProviderConfig;
  private readonly listeners = new Map<string, Set<Listener>>();
  private localEpNonce = 0n;
  private localZkNonce = 0n;

  constructor(config: ZkAceProviderConfig) {
    this.cfg = config;
    if (typeof config.epNonce === 'bigint') this.localEpNonce = config.epNonce;
    if (typeof config.zkNonce === 'bigint') this.localZkNonce = config.zkNonce;
  }

  on(event: string, listener: Listener): void {
    let set = this.listeners.get(event);
    if (!set) {
      set = new Set();
      this.listeners.set(event, set);
    }
    set.add(listener);
  }

  removeListener(event: string, listener: Listener): void {
    this.listeners.get(event)?.delete(listener);
  }

  emit(event: string, ...args: unknown[]): void {
    const set = this.listeners.get(event);
    if (!set) return;
    for (const fn of set) fn(...args);
  }

  private async resolveBigInt(val: bigint | (() => Promise<bigint>) | undefined, fallback: bigint): Promise<bigint> {
    if (typeof val === 'function') return val();
    return val ?? fallback;
  }

  private async submitCallData(callData: Hex): Promise<Hex> {
    const scheme: ValidatorScheme = this.cfg.scheme ?? 'sphincs-c7';
    const isHybrid = (this.cfg.guardian ?? ZERO_ADDRESS).toLowerCase() !== ZERO_ADDRESS;
    const epNonce = await this.resolveBigInt(this.cfg.epNonce, this.localEpNonce);
    const zkNonce = await this.resolveBigInt(this.cfg.zkNonce, this.localZkNonce);
    const authEpoch = await this.resolveBigInt(this.cfg.authEpoch, 0n);

    const fees = this.cfg.feeProvider
      ? await this.cfg.feeProvider()
      : { maxFeePerGas: 100_000_000n, maxPriorityFeePerGas: 10_000_000n };

    let op: UserOperationV07 = {
      sender: this.cfg.account,
      nonce: epNonce,
      factory: this.cfg.factory ?? null,
      factoryData: this.cfg.factoryData ?? null,
      callData,
      callGasLimit: 200_000n,
      verificationGasLimit: DEFAULT_VERIFICATION_GAS[scheme],
      preVerificationGas: DEFAULT_PRE_VERIFICATION_GAS[scheme],
      maxFeePerGas: fees.maxFeePerGas,
      maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
      signature: this.cfg.dummySignature
        ? this.cfg.dummySignature()
        : dummySignatureForScheme(scheme, isHybrid),
    };

    let paymasterIsFinal = false;
    if (this.cfg.paymaster) {
      const stub = await this.cfg.paymaster.getPaymasterStubData(op, this.cfg.chainId);
      op = stub.userOp;
      paymasterIsFinal = stub.isFinal;
    }

    const est = await this.cfg.bundler.estimateUserOperationGas(op);
    op = {
      ...op,
      callGasLimit: est.callGasLimit,
      verificationGasLimit: est.verificationGasLimit,
      preVerificationGas: est.preVerificationGas,
    };

    if (this.cfg.paymaster && !paymasterIsFinal) {
      op = await this.cfg.paymaster.getPaymasterData(op, this.cfg.chainId);
    }

    const userOpHash = await this.cfg.getUserOpHash(op);
    const signature = await this.cfg.signUserOp({ userOp: op, userOpHash, zkNonce, authEpoch });
    const signedOp: UserOperationV07 = { ...op, signature };

    const submittedHash = await this.cfg.bundler.submitUserOp(signedOp);
    if (typeof this.cfg.epNonce !== 'function') this.localEpNonce = epNonce + 1n;
    if (typeof this.cfg.zkNonce !== 'function') this.localZkNonce = zkNonce + 1n;
    return submittedHash;
  }

  async request(args: Eip1193RequestArgs): Promise<unknown> {
    const params = Array.isArray(args.params) ? args.params : args.params ? [args.params] : [];

    switch (args.method) {
      case 'eth_requestAccounts':
      case 'eth_accounts':
        return [this.cfg.account];

      case 'eth_chainId':
        return `0x${this.cfg.chainId.toString(16)}`;

      case 'net_version':
        return this.cfg.chainId.toString();

      case 'eth_sendTransaction': {
        const tx = params[0] as { to?: Address; value?: Hex | string; data?: Hex } | undefined;
        if (!tx?.to) {
          throw new Error('eth_sendTransaction requires a `to` address.');
        }
        const value = tx.value ? BigInt(tx.value) : 0n;
        const data: Hex = tx.data && tx.data.startsWith('0x') ? tx.data : '0x';
        const callData = encodeExecute(tx.to, value, data);
        return this.submitCallData(callData);
      }

      case 'wallet_getCapabilities': {
        const chainHex = `0x${this.cfg.chainId.toString(16)}`;
        return {
          [chainHex]: {
            atomic: { status: 'supported' },
            ...(this.cfg.paymaster ? { paymasterService: { supported: true } } : {}),
          },
        };
      }

      case 'wallet_sendCalls': {
        const req = params[0] as {
          chainId?: Hex | string;
          calls?: Array<{ to: Address; value?: Hex | string; data?: Hex }>;
        };
        if (!req?.calls || !Array.isArray(req.calls) || req.calls.length === 0) {
          throw new Error('wallet_sendCalls requires a non-empty `calls` array.');
        }
        if (req.chainId && BigInt(req.chainId) !== this.cfg.chainId) {
          throw new Error(
            `wallet_sendCalls chainId mismatch: requested ${BigInt(req.chainId)}, active ${this.cfg.chainId}.`,
          );
        }
        const normalized: AccountCall[] = req.calls.map((c) => ({
          target: c.to,
          value: c.value ? BigInt(c.value) : 0n,
          data: c.data && c.data.startsWith('0x') ? c.data : '0x',
        }));
        const callData =
          normalized.length === 1
            ? encodeExecute(normalized[0].target, normalized[0].value, normalized[0].data)
            : encodeExecuteBatch(normalized);
        const id = await this.submitCallData(callData);
        return { id };
      }

      case 'wallet_getCallsStatus': {
        const id = params[0] as Hex;
        if (!id) throw new Error('wallet_getCallsStatus requires a batch id.');
        // Single non-blocking receipt probe (timeout = 0 would loop; poll bundler directly via short timeout)
        let receipt: any = null;
        try {
          receipt = await this.cfg.bundler.waitForReceipt(id, 1);
        } catch {
          receipt = null;
        }
        const chainHex = `0x${this.cfg.chainId.toString(16)}`;
        if (!receipt) {
          return { version: '2.0.0', id, chainId: chainHex, status: 100, atomic: true, receipts: [] };
        }
        return {
          version: '2.0.0',
          id,
          chainId: chainHex,
          status: receipt.success === false ? 500 : 200,
          atomic: true,
          receipts: receipt.receipt ? [receipt.receipt] : [],
        };
      }

      case 'personal_sign': {
        const msg = String(params[0] ?? '');
        const hash = msg.startsWith('0x') && msg.length % 2 === 0
          ? hashMessage({ raw: msg as Hex })
          : hashMessage(msg);
        const authEpoch = await this.resolveBigInt(this.cfg.authEpoch, 0n);
        return this.cfg.signEip1271({ hash, authEpoch });
      }

      case 'eth_signTypedData_v4': {
        const rawTyped = typeof params[1] === 'string' ? JSON.parse(params[1]) : params[1];
        const hash = hashTypedData(rawTyped);
        const authEpoch = await this.resolveBigInt(this.cfg.authEpoch, 0n);
        return this.cfg.signEip1271({ hash, authEpoch });
      }

      default:
        if (this.cfg.rpcForwarder) {
          return this.cfg.rpcForwarder(args.method, params);
        }
        throw new Error(`Unsupported EIP-1193 method '${args.method}' (no rpcForwarder configured).`);
    }
  }
}

/**
 * Announces a `ZkAceEip1193Provider` via the standard EIP-6963 Multi Injected Provider Discovery
 * protocol (`eip6963:announceProvider` / `eip6963:requestProvider`). Returns an unsubscribe function.
 */
export function registerZkAceEip6963Provider(
  provider: ZkAceEip1193Provider,
  infoOverrides?: Partial<Eip6963ProviderInfo>,
  target: EventTarget = globalThis as unknown as EventTarget,
): () => void {
  const info: Eip6963ProviderInfo = {
    uuid: infoOverrides?.uuid ?? '4c7a9b30-7c4e-4d1a-9f61-202600000002',
    name: infoOverrides?.name ?? 'ZK-ACE Post-Quantum Vault',
    icon: infoOverrides?.icon ?? DEFAULT_ZKACE_SVG_ICON,
    rdns: infoOverrides?.rdns ?? 'io.zkace.vault',
  };

  const announce = () => {
    target.dispatchEvent(
      new CustomEvent('eip6963:announceProvider', {
        detail: Object.freeze({ info: Object.freeze({ ...info }), provider }),
      }),
    );
  };

  target.addEventListener('eip6963:requestProvider', announce);
  announce();

  return () => {
    target.removeEventListener('eip6963:requestProvider', announce);
  };
}
