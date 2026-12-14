import type { Address, Hex } from 'viem';
import { ENTRYPOINT_V07, serializeUserOpV07 } from './encoding.js';
import type { UserOperationV07 } from './types.js';

export interface BundlerConfig {
  /** ERC-4337 v0.7 bundler RPC URL (Pimlico, Alchemy, Alto, Stackup, etc.) */
  url: string;
  chainId: bigint;
  entryPoint?: Address;
}

// A failed HTTP response, timeout or duplicate acknowledgement does not
// establish that a submitted operation was discarded.
export class SubmissionUncertain extends Error {}
class RejectedRequest extends Error {}

export interface GasEstimateV07 {
  preVerificationGas: bigint;
  verificationGasLimit: bigint;
  callGasLimit: bigint;
}

function isSuccessReceiptStatus(status: unknown): boolean {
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

/**
 * ERC-4337 v0.7 Bundler Client (uses unpacked v0.7 RPC format).
 */
export class ZkAceBundlerClient {
  readonly chainId: bigint;
  private readonly url: string;
  private readonly entryPoint: Address;

  constructor(config: BundlerConfig) {
    this.chainId = config.chainId;
    this.url = config.url;
    this.entryPoint = config.entryPoint ?? ENTRYPOINT_V07;
  }

  private async rpc(method: string, params: unknown[]): Promise<any> {
    const response = await fetch(this.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) {
      if (method === 'eth_sendUserOperation') {
        throw new SubmissionUncertain(`Bundler HTTP ${response.status}. Check the operation hash before retrying.`);
      }
      const body = await response.text().catch(() => '');
      throw new Error(`Bundler HTTP ${response.status} (${method}): ${body.slice(0, 140)}`);
    }
    const result = await response.json();
    if (result.error) {
      const code = result.error.code;
      if (method === 'eth_sendUserOperation' && Number.isInteger(code) && code >= -32599 && code <= -32500) {
        throw new SubmissionUncertain(`Bundler RPC ${code}. Check the operation hash before retrying.`);
      }
      if (method === 'eth_sendUserOperation' && [-32600, -32601, -32602].includes(result.error.code)) {
        throw new RejectedRequest(result.error.message || 'Invalid UserOperation request');
      }
      throw new Error(`Bundler error (${method}): ${result.error.message || JSON.stringify(result.error)}`);
    }
    if (!('result' in result)) throw new Error('Missing bundler RPC result for ' + method);
    return result.result;
  }

  async estimateUserOperationGas(userOp: UserOperationV07): Promise<GasEstimateV07> {
    const res = await this.rpc('eth_estimateUserOperationGas', [
      serializeUserOpV07(userOp),
      this.entryPoint,
    ]);
    for (const field of ['preVerificationGas', 'verificationGasLimit', 'callGasLimit']) {
      const value = res?.[field];
      if (!(typeof value === 'string' && /^(0x[0-9a-f]+|[0-9]+)$/i.test(value)) &&
          !(typeof value === 'number' && Number.isSafeInteger(value))) throw new Error('Invalid estimate for ' + field);
      if (BigInt(value) <= 0n || BigInt(value) >= 1n << (field === 'preVerificationGas' ? 256n : 128n)) {
        throw new Error('Gas estimate out of range for ' + field);
      }
    }
    return {
      preVerificationGas: BigInt(res.preVerificationGas),
      verificationGasLimit: BigInt(res.verificationGasLimit),
      callGasLimit: BigInt(res.callGasLimit),
    };
  }

  async submitUserOp(userOp: UserOperationV07): Promise<Hex> {
    const payload = serializeUserOpV07(userOp);
    try {
      const hash = await this.rpc('eth_sendUserOperation', [payload, this.entryPoint]);
      if (typeof hash !== 'string' || !/^0x[0-9a-f]{64}$/i.test(hash)) throw new Error('Invalid bundler UserOperation hash');
      return hash as Hex;
    } catch (error) {
      if (error instanceof RejectedRequest || error instanceof SubmissionUncertain) throw error;
      throw new SubmissionUncertain('No definitive UserOperation acknowledgement.', { cause: error });
    }
  }

  /** One RPC call. A null result means pending. Transport failures propagate. */
  async getUserOperationReceipt(userOpHash: Hex, sender?: Address) {
    if (!/^0x[0-9a-f]{64}$/i.test(userOpHash)) throw new Error('Invalid UserOperation hash');
    const result = await this.rpc('eth_getUserOperationReceipt', [userOpHash]);
    if (result === null) return null;
    if (typeof result?.success !== 'boolean' ||
        (result.entryPoint !== undefined && (typeof result.entryPoint !== 'string' || result.entryPoint.toLowerCase() !== this.entryPoint.toLowerCase())) ||
        (result.sender !== undefined && (typeof result.sender !== 'string' || !/^0x[0-9a-f]{40}$/i.test(result.sender) ||
          (sender && result.sender.toLowerCase() !== sender.toLowerCase()))) ||
        typeof result.receipt?.transactionHash !== 'string' || !/^0x[0-9a-f]{64}$/i.test(result.receipt.transactionHash) ||
        !isSuccessReceiptStatus(result.receipt?.status) ||
        typeof result.userOpHash !== 'string' || result.userOpHash.toLowerCase() !== userOpHash.toLowerCase()) {
      throw new Error('Invalid UserOperation receipt');
    }
    return result as { userOpHash: Hex; success: boolean; receipt: { transactionHash: Hex; status?: Hex | string | number } };
  }

  async waitForReceipt(userOpHash: Hex, timeout = 90_000, sender?: Address) {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      const receipt = await this.getUserOperationReceipt(userOpHash, sender);
      if (receipt) return receipt;
      await new Promise((r) => setTimeout(r, Math.min(2000, Math.max(0, timeout - (Date.now() - start)))));
    }
    throw new Error('Confirmation pending for UserOperation ' + userOpHash);
  }
}
