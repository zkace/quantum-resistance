import type { Address, Hex } from 'viem';
import { computePqEip1271Message, computePqUserOpMessage, ZERO_ADDRESS } from './encoding.js';
import type { ProofResultV2, ValidatorScheme, ZkAceWitnessV2 } from './types.js';

/**
 * ZK-ACE v2 Post-Quantum Authorization Prover / Signer.
 *
 * Supports both modular v2 authorization engines:
 *   - 'sphincs-c7' (default): ~106k gas, 3,704 B, pure Keccak-256 stateless hash-based signatures.
 *   - 'stark-v2' (optional): True-ZK Poseidon2 STARK (96 blinding rows, 256-bit secret, ~24.5 KB).
 */
export class ZkAceProver {
  private sphincsModule: any = null;
  private starkModule: any = null;

  async initSphincs(wasmModule: any): Promise<void> {
    this.sphincsModule = wasmModule;
  }

  async initStark(wasmModule: any): Promise<void> {
    this.starkModule = wasmModule;
  }

  /** Backward-compatible initializer: auto-detects module exports. */
  async init(wasmModule: any): Promise<void> {
    if (wasmModule?.SphincsSession || wasmModule?.compute_sphincs_commitment) {
      this.sphincsModule = wasmModule;
    }
    if (wasmModule?.generate_stark_v2_proof) {
      this.starkModule = wasmModule;
    }
  }

  isReady(scheme: ValidatorScheme = 'sphincs-c7'): boolean {
    return scheme === 'sphincs-c7' ? this.sphincsModule != null : this.starkModule != null;
  }

  async authorizeUserOp(
    witness: ZkAceWitnessV2,
    userOpHash: Hex,
  ): Promise<ProofResultV2> {
    const scheme: ValidatorScheme = witness.scheme ?? 'sphincs-c7';
    if (!/^0x[0-9a-fA-F]{64}$/.test(userOpHash)) {
      throw new Error('userOpHash must be exactly 32 bytes.');
    }

    // Bind (account, guardian, authEpoch, userOpHash) matching ZkAceAccountV2.pqUserOpMessage
    const scopedMessage: Hex = witness.account
      ? computePqUserOpMessage(
          witness.account,
          witness.guardian ?? ZERO_ADDRESS,
          witness.authEpoch ?? 0n,
          userOpHash,
        )
      : userOpHash;

    if (scheme === 'sphincs-c7') {
      if (!this.sphincsModule?.SphincsSession) {
        throw new Error('SPHINCS- C7 WASM module not initialized. Call initSphincs() first.');
      }
      const clean = witness.secret.replace(/^0x/, '');
      if (clean.length < 64 || clean.length % 2 !== 0) {
        throw new Error('SPHINCS- C7 seed must be at least 32 bytes (64 hex chars).');
      }
      const seedBytes = new Uint8Array(clean.length / 2);
      for (let i = 0; i < seedBytes.length; i++) {
        seedBytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
      }
      const session = new this.sphincsModule.SphincsSession(seedBytes);
      seedBytes.fill(0);
      try {
        const idCom = session.commitment() as Hex;
        const signature = session.sign_user_op(witness.chainId, witness.nonce, scopedMessage) as Hex;
        return {
          scheme: 'sphincs-c7',
          idCom,
          signature,
          byteLength: (signature.length - 2) / 2,
        };
      } finally {
        session.destroy();
      }
    }

    // Optional True-ZK STARK v2 path — serialize u64 chain_id/nonce as exact decimal strings (no 53-bit Number loss)
    if (!this.starkModule?.generate_stark_v2_proof) {
      throw new Error('STARK v2 WASM module not initialized. Call initStark() first.');
    }
    if (!/^0x[0-9a-fA-F]{64}$/.test(witness.secret)) {
      throw new Error('STARK v2 secret must be exactly 32 bytes (256-bit entropy).');
    }

    const witnessJson = JSON.stringify({
      secret: witness.secret,
      chain_id: witness.chainId.toString(),
      nonce: witness.nonce.toString(),
      user_op_hash: scopedMessage,
    });
    const parsed = JSON.parse(this.starkModule.generate_stark_v2_proof(witnessJson)) as {
      proof: Hex;
      id_com: Hex;
      proof_bytes: number;
    };

    return {
      scheme: 'stark-v2',
      idCom: parsed.id_com,
      signature: parsed.proof,
      byteLength: parsed.proof_bytes,
    };
  }

  /**
   * Produce a post-quantum EIP-1271 signature bound to `ZkAceAccountV2.pqEip1271Message(guardian, authEpoch, hash)`.
   * Supports both `sphincs-c7` (3,704 B, pure Keccak-256) and `stark-v2` (True-ZK Poseidon2 STARK).
   */
  async signEip1271(
    witness: Omit<ZkAceWitnessV2, 'nonce'> & { account: Address },
    hash: Hex,
  ): Promise<ProofResultV2> {
    const scheme: ValidatorScheme = witness.scheme ?? 'sphincs-c7';
    if (!/^0x[0-9a-fA-F]{64}$/.test(hash)) {
      throw new Error('EIP-1271 digest hash must be exactly 32 bytes.');
    }
    if (!/^0x[0-9a-fA-F]{40}$/.test(witness.account)) {
      throw new Error('account must be a valid 20-byte EVM address.');
    }

    const scopedDigest = computePqEip1271Message(
      witness.guardian ?? ZERO_ADDRESS,
      witness.authEpoch ?? 0n,
      hash,
    );

    if (scheme === 'sphincs-c7') {
      if (!this.sphincsModule?.SphincsSession) {
        throw new Error('SPHINCS- C7 WASM module not initialized. Call initSphincs() first.');
      }
      const clean = witness.secret.replace(/^0x/, '');
      if (clean.length < 64 || clean.length % 2 !== 0) {
        throw new Error('SPHINCS- C7 seed must be at least 32 bytes (64 hex chars).');
      }
      const seedBytes = new Uint8Array(clean.length / 2);
      for (let i = 0; i < seedBytes.length; i++) {
        seedBytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
      }
      const session = new this.sphincsModule.SphincsSession(seedBytes);
      seedBytes.fill(0);
      try {
        const idCom = session.commitment() as Hex;
        const signature = session.sign_eip1271(
          witness.chainId,
          witness.account,
          scopedDigest,
        ) as Hex;
        return {
          scheme: 'sphincs-c7',
          idCom,
          signature,
          byteLength: (signature.length - 2) / 2,
        };
      } finally {
        session.destroy();
      }
    }

    if (!this.starkModule?.generate_stark_v2_eip1271_proof) {
      throw new Error('STARK v2 WASM EIP-1271 prover not initialized. Call initStark() first.');
    }
    if (!/^0x[0-9a-fA-F]{64}$/.test(witness.secret)) {
      throw new Error('STARK v2 secret must be exactly 32 bytes (256-bit entropy).');
    }

    const signature = this.starkModule.generate_stark_v2_eip1271_proof(
      witness.secret,
      witness.chainId,
      witness.account,
      scopedDigest,
    ) as Hex;
    const idCom = (
      this.starkModule.compute_stark_v2_commitment
        ? this.starkModule.compute_stark_v2_commitment(witness.secret)
        : `0x${'00'.repeat(32)}`
    ) as Hex;

    return {
      scheme: 'stark-v2',
      idCom,
      signature,
      byteLength: (signature.length - 2) / 2,
    };
  }
}
