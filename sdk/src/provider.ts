import { hashMessage, hashTypedData, type Address, type Hex } from 'viem';
import { SubmissionUncertain, type ZkAceBundlerClient } from './bundler.js';
import {
  dummySignatureForScheme,
  checkFactory,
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
  /** Optional read-only code lookup used by `reconcileDeployment()` to confirm on-chain deployment. */
  getCode?: (address: Address) => Promise<Hex | undefined>;
  /** Receives all unhandled methods. Restrict it to the reads your application supports. */
  rpcForwarder?: (method: string, params?: unknown[]) => Promise<unknown>;
}

type Listener = (...args: any[]) => void;

const DEFAULT_ZKACE_SVG_ICON =
  'data:image/svg+xml;utf8,' +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#08080E"/><path d="M32 10L50 18v14c0 12-7.5 21.5-18 25C21.5 53.5 14 44 14 32V18L32 10z" fill="none" stroke="#F0A830" stroke-width="4"/></svg>',
  );

/**
 * Single-account EIP-1193 + EIP-5792 (`wallet_sendCalls`) + EIP-6963 Post-Quantum Wallet Provider.
 *
 * The caller supplies authorization, fee and nonce policies. Use callback
 * nonces for an account shared with other clients. Static values seed a
 * local sequence and require reconciliation after a dropped operation.
 */
export class ZkAceEip1193Provider {
  private readonly cfg: ZkAceProviderConfig;
  private readonly listeners = new Map<string, Set<Listener>>();
  private submission: Promise<void> = Promise.resolve();
  private deploymentOp?: { hash: Hex; epNonce: bigint; zkNonce: bigint };
  private uncertain?: { hash: Hex; epNonce: bigint; zkNonce: bigint; creating: boolean };
  private deployed = false;
  private localEpNonce = 0n;
  private localZkNonce = 0n;

  constructor(config: ZkAceProviderConfig) {
    checkFactory(config);
    if (config.bundler.chainId != null && config.bundler.chainId !== config.chainId) {
      throw new Error('Configured bundler chainId mismatch.');
    }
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

  /**
   * Clears a pending counterfactual deployment tracker (e.g., after confirming a deployment
   * UserOp was dropped from the bundler mempool). Only a confirmed drop permits reuse
   * of the static nonce pair. Callback nonces are always read from the host.
   * Pass true only after confirming that the account exists on-chain.
   */
  clearPendingDeployment(markDeployed = false): void {
    const pending = this.deploymentOp;
    if (pending && !markDeployed) {
      if (typeof this.cfg.epNonce !== 'function') this.localEpNonce = pending.epNonce;
      if (typeof this.cfg.zkNonce !== 'function') this.localZkNonce = pending.zkNonce;
    }
    this.deploymentOp = undefined;
    if (markDeployed) this.deployed = true;
  }

  /** A false result means deployment is unconfirmed. It does not prove a drop. */
  async reconcileDeployment(): Promise<boolean> {
    if (this.deployed) return true;
    const pending = this.deploymentOp;
    let confirmed = false;
    let receiptError: unknown;
    if (pending) {
      try {
        // Reverted execution can still leave a deployed account.
        confirmed = !!(await this.cfg.bundler.getUserOperationReceipt(pending.hash, this.cfg.account));
      } catch (error) {
        receiptError = error;
      }
    }
    if (!confirmed && this.cfg.getCode) {
      const code = await this.cfg.getCode(this.cfg.account);
      confirmed = !!code && /^0x(?:[0-9a-f]{2})+$/i.test(code);
    }
    // A slow lookup must never clear a newer attempt, even for the same hash.
    if (pending !== this.deploymentOp) return this.deployed;
    if (confirmed) this.clearPendingDeployment(true);
    else if (receiptError) throw receiptError;
    return this.deployed;
  }

  private async resolveBigInt(val: bigint | (() => Promise<bigint>) | undefined, fallback: bigint): Promise<bigint> {
    if (typeof val === 'function') return val();
    return val ?? fallback;
  }

  private checkAccount(addr: unknown) {
    if (addr != null && String(addr).toLowerCase() !== this.cfg.account.toLowerCase()) {
      throw new Error('Requested account does not match the active vault.');
    }
  }

  /** The hash to reconcile with wallet_getCallsStatus after losing a submission reply. */
  get pendingSubmissionHash(): Hex | undefined {
    return this.uncertain?.hash;
  }

  /** Only after the host independently establishes a drop. A null receipt is insufficient. */
  confirmSubmissionDropped(hash: Hex): void {
    if (!this.uncertain || this.uncertain.hash.toLowerCase() !== hash.toLowerCase()) {
      throw new Error('No matching unresolved submission.');
    }
    this.uncertain = undefined;
  }

  private advanceNonces(epNonce: bigint, zkNonce: bigint): void {
    if (typeof this.cfg.epNonce !== 'function') this.localEpNonce = epNonce + 1n;
    if (typeof this.cfg.zkNonce !== 'function') this.localZkNonce = zkNonce + 1n;
  }

  private submitCallData(callData: Hex): Promise<Hex> {
    const next = this.submission.then(() => this.submitNext(callData));
    this.submission = next.then(() => {}, () => {});
    return next;
  }

  private callValue(value: unknown): bigint {
    if (value == null) return 0n;
    if ((typeof value === 'number' && !Number.isSafeInteger(value)) ||
        !['string', 'number', 'bigint'].includes(typeof value) ||
        !/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(String(value))) {
      throw new Error('Expected exact integer wei. Use an RPC hex quantity or decimal string.');
    }
    const n = BigInt(String(value));
    if (n >= (1n << 256n)) throw new Error('Value exceeds uint256.');
    return n;
  }

  private async submitNext(callData: Hex): Promise<Hex> {
    if (this.uncertain) throw new SubmissionUncertain('Check unresolved UserOperation ' + this.uncertain.hash + ' before another send.');
    if (this.deploymentOp && !this.deployed) {
      const confirmed = await this.reconcileDeployment();
      if (!confirmed) {
        throw new Error(
          'Vault deployment still pending: ' +
            this.deploymentOp?.hash +
            '. Call reconcileDeployment() or clearPendingDeployment() after verifying bundler status.',
        );
      }
    }
    const scheme: ValidatorScheme = this.cfg.scheme ?? 'sphincs-c7';
    const isHybrid = (this.cfg.guardian ?? ZERO_ADDRESS).toLowerCase() !== ZERO_ADDRESS;
    const epNonce = typeof this.cfg.epNonce === 'function' ? await this.cfg.epNonce() : this.localEpNonce;
    const zkNonce = typeof this.cfg.zkNonce === 'function' ? await this.cfg.zkNonce() : this.localZkNonce;
    const authEpoch = await this.resolveBigInt(this.cfg.authEpoch, 0n);

    const fees = this.cfg.feeProvider
      ? await this.cfg.feeProvider()
      : { maxFeePerGas: 100_000_000n, maxPriorityFeePerGas: 10_000_000n };

    let op: UserOperationV07 = {
      sender: this.cfg.account,
      nonce: epNonce,
      factory: this.deployed ? null : this.cfg.factory ?? null,
      factoryData: this.deployed ? null : this.cfg.factoryData ?? null,
      callData,
      callGasLimit: 200_000n,
      verificationGasLimit: DEFAULT_VERIFICATION_GAS[scheme] + (this.cfg.factory && !this.deployed ? 2_200_000n : 0n),
      preVerificationGas: DEFAULT_PRE_VERIFICATION_GAS[scheme],
      maxFeePerGas: fees.maxFeePerGas,
      maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
      signature: this.cfg.dummySignature
        ? this.cfg.dummySignature()
        : dummySignatureForScheme(scheme, isHybrid),
    };

    let paymasterIsFinal = false;
    let legacySponsor = false;
    let finalStubRaw: Record<string, unknown> | null = null;
    if (this.cfg.paymaster) {
      try {
        const stub = await this.cfg.paymaster.getPaymasterStubData(op, this.cfg.chainId);
        op = stub.userOp;
        paymasterIsFinal = stub.isFinal;
        if (stub.isFinal) finalStubRaw = stub.raw as Record<string, unknown>;
      } catch (error) {
        if ((error as { code?: number })?.code !== -32601) throw error;
        // Legacy sponsorship must sign the estimated gas fields.
        legacySponsor = true;
      }
    }

    const est = await this.cfg.bundler.estimateUserOperationGas(op);
    if (paymasterIsFinal && finalStubRaw) {
      // Preserve sponsor-signed gas fields returned with `isFinal: true` to avoid invalidating paymasterData.
      op = {
        ...op,
        callGasLimit: finalStubRaw.callGasLimit != null ? op.callGasLimit : est.callGasLimit,
        verificationGasLimit:
          finalStubRaw.verificationGasLimit != null
            ? op.verificationGasLimit
            : est.verificationGasLimit > op.verificationGasLimit
              ? est.verificationGasLimit
              : op.verificationGasLimit,
        preVerificationGas:
          finalStubRaw.preVerificationGas != null ? op.preVerificationGas : est.preVerificationGas,
      };
    } else {
      op = {
        ...op,
        callGasLimit: est.callGasLimit,
        // Invalid dummy signatures can exit validation before the real proof.
        verificationGasLimit:
          est.verificationGasLimit > op.verificationGasLimit
            ? est.verificationGasLimit
            : op.verificationGasLimit,
        preVerificationGas: est.preVerificationGas,
      };
    }

    if (this.cfg.paymaster && !paymasterIsFinal) {
      op = legacySponsor
        ? await this.cfg.paymaster.sponsorUserOp(op, this.cfg.chainId)
        : await this.cfg.paymaster.getPaymasterData(op, this.cfg.chainId);
    }

    const userOpHash = await this.cfg.getUserOpHash(op);
    if (typeof userOpHash !== 'string' || !/^0x[0-9a-f]{64}$/i.test(userOpHash)) throw new Error('Invalid UserOperation hash.');
    const signature = await this.cfg.signUserOp({ userOp: op, userOpHash, zkNonce, authEpoch });
    const signedOp: UserOperationV07 = { ...op, signature };

    let submittedHash: Hex;
    try {
      submittedHash = await this.cfg.bundler.submitUserOp(signedOp);
      if (typeof submittedHash !== 'string' || submittedHash.toLowerCase() !== userOpHash.toLowerCase()) {
        throw new SubmissionUncertain('Unexpected submission hash.');
      }
    } catch (error) {
      if (!(error instanceof SubmissionUncertain)) throw error;
      this.uncertain = { hash: userOpHash, epNonce, zkNonce, creating: Boolean(op.factory) };
      throw new SubmissionUncertain(error.message + ' Check UserOperation ' + userOpHash + ' before retrying.', { cause: error });
    }
    if (op.factory) this.deploymentOp = { hash: submittedHash, epNonce, zkNonce };
    this.advanceNonces(epNonce, zkNonce);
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
        const tx = params[0] as { from?: Address; chainId?: Hex; to?: Address; value?: Hex | string; data?: Hex; input?: Hex } | undefined;
        if (!tx?.to) {
          throw new Error('eth_sendTransaction requires a `to` address.');
        }
        this.checkAccount(tx.from);
        if (tx.chainId != null && BigInt(tx.chainId) !== this.cfg.chainId) throw new Error('Transaction chainId mismatch.');
        const value = this.callValue(tx.value);
        if (tx.data != null && tx.input != null && tx.data.toLowerCase() !== tx.input.toLowerCase()) {
          throw new Error('Transaction data and input disagree.');
        }
        const data = tx.data ?? tx.input ?? '0x';
        if (!/^0x([0-9a-f]{2})*$/i.test(data)) throw new Error('Invalid transaction data');
        const callData = encodeExecute(tx.to, value, data);
        const id = await this.submitCallData(callData);
        const deployment = this.deploymentOp;
        const result = await this.cfg.bundler.waitForReceipt(id, undefined, this.cfg.account).catch((error) => {
          throw new Error('Could not confirm submitted UserOperation ' + id + ': ' + String(error));
        });
        const hash = result?.receipt?.transactionHash;
        if (deployment && this.deploymentOp === deployment && deployment.hash === id && typeof result.success === 'boolean' && /^0x[0-9a-f]{64}$/i.test(hash)) {
          this.clearPendingDeployment(true);
        }
        if (!/^0x[0-9a-f]{64}$/i.test(hash) || result.success !== true) {
          throw new Error('UserOperation failed or unconfirmed: ' + id + (hash ? ' (tx ' + hash + ')' : ''));
        }
        return hash;
      }

      case 'wallet_getCapabilities': {
        const chainHex = `0x${this.cfg.chainId.toString(16)}`;
        return {
          [chainHex]: {
            atomic: { status: 'supported' },
            // Sponsorship is configured by the host. No dApp-selected paymasterService.
          },
        };
      }

      case 'wallet_sendCalls': {
        const req = params[0] as {
          from?: Address;
          chainId?: Hex | string;
          capabilities?: Record<string, { optional?: boolean }>;
          calls?: Array<{ to: Address; value?: Hex | string; data?: Hex;
            capabilities?: Record<string, { optional?: boolean }> }>;
        };
        if (!req?.calls || !Array.isArray(req.calls) || req.calls.length === 0) {
          throw new Error('wallet_sendCalls requires a non-empty `calls` array.');
        }
        this.checkAccount(req.from);
        for (const { capabilities } of [req, ...req.calls]) {
          for (const [name, capability] of Object.entries(capabilities ?? {})) {
            if (capability?.optional !== true) throw new Error('Unsupported required capability: ' + name);
          }
        }
        if (req.chainId != null && BigInt(req.chainId) !== this.cfg.chainId) {
          throw new Error(
            `wallet_sendCalls chainId mismatch: requested ${BigInt(req.chainId)}, active ${this.cfg.chainId}.`,
          );
        }
        if (req.calls.some(c => c.data != null && !/^0x([0-9a-f]{2})*$/i.test(c.data))) {
          throw new Error('Invalid call data');
        }
        const normalized: AccountCall[] = req.calls.map((c) => ({
          target: c.to,
          value: this.callValue(c.value),
          data: c.data ?? '0x',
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
        if (!/^0x[0-9a-f]{64}$/i.test(id)) throw new Error('Invalid batch id.');
        const uncertain = this.uncertain;
        const deployment = this.deploymentOp;
        const receipt = await this.cfg.bundler.getUserOperationReceipt(id, this.cfg.account);
        const chainHex = `0x${this.cfg.chainId.toString(16)}`;
        if (!receipt) {
          return { version: '2.0.0', id, chainId: chainHex, status: 100, atomic: true, receipts: [] };
        }
        // Ignore a late reply for a previous attempt, even if the host retried the same hash.
        if (deployment && this.deploymentOp === deployment && deployment.hash.toLowerCase() === id.toLowerCase()) {
          this.clearPendingDeployment(true);
        }
        if (uncertain && this.uncertain === uncertain && uncertain.hash.toLowerCase() === id.toLowerCase()) {
          this.advanceNonces(uncertain.epNonce, uncertain.zkNonce);
          if (uncertain.creating) this.deployed = true;
          this.uncertain = undefined;
        }
        return {
          version: '2.0.0',
          id,
          chainId: chainHex,
          status: receipt.success ? 200 : 500,
          atomic: true,
          // EIP-5792 reports the wallet call outcome. Preserve the raw bundle in the bundler API.
          receipts: receipt.receipt ? [{ ...receipt.receipt, status: receipt.success ? '0x1' : '0x0' }] : [],
        };
      }

      case 'personal_sign': {
        this.checkAccount(params[1]);
        const msg = String(params[0] ?? '');
        const hash = /^0x([0-9a-f]{2})*$/i.test(msg)
          ? hashMessage({ raw: msg as Hex })
          : hashMessage(msg);
        const authEpoch = await this.resolveBigInt(this.cfg.authEpoch, 0n);
        return this.cfg.signEip1271({ hash, authEpoch });
      }

      case 'eth_signTypedData_v4': {
        this.checkAccount(params[0]);
        const rawTyped = typeof params[1] === 'string' ? JSON.parse(params[1]) : params[1];
        if (rawTyped?.domain?.chainId != null && BigInt(rawTyped.domain.chainId) !== this.cfg.chainId) {
          throw new Error('Typed data chainId mismatch.');
        }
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
    uuid: infoOverrides?.uuid ?? globalThis.crypto.randomUUID(),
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
