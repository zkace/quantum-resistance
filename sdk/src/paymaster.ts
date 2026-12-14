import { isAddress, type Address, type Hex } from 'viem';
import { ENTRYPOINT_V07, serializeUserOpV07 } from './encoding.js';
import type { Erc7677PaymasterResult, UserOperationV07 } from './types.js';

export interface PaymasterConfig {
  /** ERC-7677 (or legacy pm_sponsorUserOperation) paymaster JSON-RPC URL. */
  url: string;
  /** Chain ID required for ERC-7677 `pm_getPaymasterStubData` / `pm_getPaymasterData`. */
  chainId?: bigint;
  entryPoint?: Address;
  /** Optional provider-specific ERC-7677 paymaster context (e.g., sponsorshipPolicyId or ERC-20 token). */
  context?: Record<string, unknown>;
  /** HTTP request timeout in milliseconds (default 15,000). */
  timeoutMs?: number;
}

/**
 * Standards-compliant ERC-7677 Paymaster Client for ERC-4337 v0.7 UserOperations,
 * with graceful fallback to legacy `pm_sponsorUserOperation` on older paymasters.
 */
export class ZkAcePaymaster {
  private readonly url: string;
  private readonly chainId?: bigint;
  private readonly entryPoint: Address;
  private readonly context: Record<string, unknown>;
  private readonly timeoutMs: number;

  constructor(config: PaymasterConfig) {
    this.url = config.url;
    this.chainId = config.chainId;
    this.entryPoint = config.entryPoint ?? ENTRYPOINT_V07;
    this.context = config.context ?? {};
    this.timeoutMs = config.timeoutMs ?? 15_000;
  }

  private async rpc(method: string, params: unknown[]): Promise<any> {
    const response = await fetch(this.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(this.timeoutMs),
    });

    if (!response.ok) {
      const body = await response.text().catch(() => '');
      throw new Error(`Paymaster HTTP ${response.status} (${method}): ${body.slice(0, 140)}`);
    }

    const result = await response.json();
    if (result.error) {
      const err = new Error(
        `Paymaster error (${method}): ${result.error.message || JSON.stringify(result.error)}`,
      ) as Error & { code?: number };
      if (typeof result.error.code === 'number') {
        err.code = result.error.code;
      }
      throw err;
    }

    return result.result;
  }

  private mergeResult(userOp: UserOperationV07, r: Record<string, unknown>, final = true): UserOperationV07 {
    if (!r || typeof r !== 'object') throw new Error('Missing sponsorship result.');
    const address = r.paymaster ?? userOp.paymaster;
    if (typeof address !== 'string' || !isAddress(address) || BigInt(address) === 0n ||
        (userOp.paymaster && userOp.paymaster.toLowerCase() !== address.toLowerCase()) ||
        (final && r.isFinal === false) ||
        typeof r.paymasterData !== 'string' || !/^0x([0-9a-f]{2})*$/i.test(r.paymasterData)) {
      throw new Error('Paymaster did not return valid sponsorship data.');
    }
    function gas(value: unknown, fallback: bigint, bits = 128) {
      if (value == null) return fallback;
      if (typeof value === 'number' && !Number.isSafeInteger(value)) throw new Error('Inexact paymaster gas limit.');
      if (!['string', 'bigint', 'number'].includes(typeof value)) throw new Error('Invalid paymaster gas limit.');
      if (!/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(String(value))) throw new Error('Invalid paymaster gas limit.');
      const n = BigInt(String(value));
      if (n >= 1n << BigInt(bits)) throw new Error('Invalid paymaster gas limit.');
      return n;
    }
    return {
      ...userOp,
      paymaster: address,
      paymasterData: r.paymasterData as Hex,
      paymasterVerificationGasLimit: gas(r.paymasterVerificationGasLimit, userOp.paymasterVerificationGasLimit ?? 100_000n),
      paymasterPostOpGasLimit: gas(r.paymasterPostOpGasLimit, userOp.paymasterPostOpGasLimit ?? 50_000n),
      callGasLimit: gas(r.callGasLimit, userOp.callGasLimit),
      verificationGasLimit: gas(r.verificationGasLimit, userOp.verificationGasLimit),
      preVerificationGas: gas(r.preVerificationGas, userOp.preVerificationGas, 256),
    };
  }

  /**
   * ERC-7677 step 1: request stub paymaster data for accurate `eth_estimateUserOperationGas`.
   */
  async getPaymasterStubData(
    userOp: UserOperationV07,
    chainId?: bigint,
    context?: Record<string, unknown>,
  ): Promise<{ userOp: UserOperationV07; isFinal: boolean; raw: Erc7677PaymasterResult }> {
    if (chainId != null && this.chainId != null && this.chainId !== chainId) {
      throw new Error('Configured paymaster chainId mismatch.');
    }
    const cid = chainId ?? this.chainId;
    if (cid == null) {
      throw new Error('chainId is required for ERC-7677 pm_getPaymasterStubData.');
    }
    const r = await this.rpc('pm_getPaymasterStubData', [
      serializeUserOpV07(userOp),
      this.entryPoint,
      `0x${cid.toString(16)}`,
      context ?? this.context,
    ]);
    return {
      userOp: this.mergeResult(userOp, r ?? {}, false),
      isFinal: r?.isFinal === true,
      raw: (r ?? {}) as Erc7677PaymasterResult,
    };
  }

  /**
   * ERC-7677 step 2: request signed paymaster data after gas estimation and before computing `userOpHash`.
   */
  async getPaymasterData(
    userOp: UserOperationV07,
    chainId?: bigint,
    context?: Record<string, unknown>,
  ): Promise<UserOperationV07> {
    if (chainId != null && this.chainId != null && this.chainId !== chainId) {
      throw new Error('Configured paymaster chainId mismatch.');
    }
    const cid = chainId ?? this.chainId;
    if (cid == null) {
      throw new Error('chainId is required for ERC-7677 pm_getPaymasterData.');
    }
    const r = await this.rpc('pm_getPaymasterData', [
      serializeUserOpV07(userOp),
      this.entryPoint,
      `0x${cid.toString(16)}`,
      context ?? this.context,
    ]);
    return this.mergeResult(userOp, r ?? {});
  }

  /**
   * High-level sponsorship helper: uses ERC-7677 `pm_getPaymasterData` when `chainId` is known,
   * automatically falling back to legacy `pm_sponsorUserOperation` if the server returns `-32601`
   * (Method not found) or when no `chainId` is configured.
   */
  async sponsorUserOp(
    userOp: UserOperationV07,
    chainId?: bigint,
    context?: Record<string, unknown>,
  ): Promise<UserOperationV07> {
    if (chainId != null && this.chainId != null && this.chainId !== chainId) {
      throw new Error('Configured paymaster chainId mismatch.');
    }
    const cid = chainId ?? this.chainId;
    if (cid != null) {
      try {
        return await this.getPaymasterData(userOp, cid, context);
      } catch (err: any) {
        if (err?.code !== -32601) {
          throw err;
        }
      }
    }

    const r = await this.rpc('pm_sponsorUserOperation', [
      serializeUserOpV07(userOp),
      this.entryPoint,
      ...(context || Object.keys(this.context).length > 0 ? [context ?? this.context] : []),
    ]);
    return this.mergeResult(userOp, r ?? {});
  }
}
