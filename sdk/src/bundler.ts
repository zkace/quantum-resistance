import type { Address, Hex } from 'viem';
import { ENTRYPOINT_V07, serializeUserOpV07 } from './encoding.js';
import type { UserOperationV07 } from './types.js';

export interface BundlerConfig {
  /** ERC-4337 v0.7 bundler RPC URL (Pimlico, Alchemy, Alto, Stackup, etc.) */
  url: string;
  chainId: bigint;
  entryPoint?: Address;
}

export interface GasEstimateV07 {
  preVerificationGas: bigint;
  verificationGasLimit: bigint;
  callGasLimit: bigint;
}

/**
 * Standards-compliant ERC-4337 v0.7 Bundler Client (uses unpacked v0.7 RPC format).
 */
export class ZkAceBundlerClient {
  private readonly url: string;
  private readonly entryPoint: Address;

  constructor(config: BundlerConfig) {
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
      const body = await response.text().catch(() => '');
      throw new Error(`Bundler HTTP ${response.status} (${method}): ${body.slice(0, 140)}`);
    }
    const result = await response.json();
    if (result.error) {
      throw new Error(`Bundler error (${method}): ${result.error.message || JSON.stringify(result.error)}`);
    }
    return result.result;
  }

  async estimateUserOperationGas(userOp: UserOperationV07): Promise<GasEstimateV07> {
    const res = await this.rpc('eth_estimateUserOperationGas', [
      serializeUserOpV07(userOp),
      this.entryPoint,
    ]);
    return {
      preVerificationGas: BigInt(res.preVerificationGas),
      verificationGasLimit: BigInt(res.verificationGasLimit),
      callGasLimit: BigInt(res.callGasLimit),
    };
  }

  async submitUserOp(userOp: UserOperationV07): Promise<Hex> {
    return (await this.rpc('eth_sendUserOperation', [
      serializeUserOpV07(userOp),
      this.entryPoint,
    ])) as Hex;
  }

  async waitForReceipt(userOpHash: Hex, timeout = 90_000): Promise<any> {
    const start = Date.now();
    while (Date.now() - start < timeout) {
      const receipt = await this.rpc('eth_getUserOperationReceipt', [userOpHash]);
      if (receipt) return receipt;
      await new Promise((r) => setTimeout(r, 2000));
    }
    throw new Error('Timeout waiting for UserOperation receipt');
  }
}
