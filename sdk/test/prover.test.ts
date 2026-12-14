import { describe, expect, it, vi } from 'vitest';
import {
  buildHybridEip1271TypedData,
  buildHybridUserOpTypedData,
  computePqEip1271Message,
  computePqUserOpMessage,
  dummySignatureForScheme,
  encodeExecute,
  encodeExecuteBatch,
  packHybridSignature,
  packUserOperation,
  serializeTypedDataForEip1193,
  serializeUserOpV07,
  ZERO_ADDRESS,
} from '../src/encoding.js';
import { ZkAceBundlerClient } from '../src/bundler.js';
import {
  computeMultisigCommitment,
  computeMultisigEip1271Message,
  computeMultisigUserOpMessage,
  dummyMultisigSignature,
  encodeMultisigSignature,
  sortAndValidateSigners,
} from '../src/multisig.js';
import { ZkAcePaymaster } from '../src/paymaster.js';
import { registerZkAceEip6963Provider, ZkAceEip1193Provider } from '../src/provider.js';
import { ZkAceProver } from '../src/prover.js';
import {
  buildSafeGuardApproveRequest,
  buildSafeGuardPopRequest,
  computeSafeApprovalMessage,
  computeSafePopMessage,
  encodeApproveAndExec,
  encodeApproveTxHash,
  encodeSafeGuardDisable,
  encodeSafeGuardEnable,
  encodeSafeGuardRevoke,
  encodeSafeSetGuard,
  SAFE_GUARD_INTERFACE_ID,
  ZK_ACE_SAFE_GUARD_ADDRESS,
} from '../src/safeguard.js';
import { buildEip1271Signature, buildUnsignedUserOp, buildZkAceUserOp } from '../src/userop.js';

describe('ZK-ACE v2 encoding & ERC-4337 v0.7 serialization', () => {
  it('serializes unpacked v0.7 RPC format (not packed struct)', () => {
    const op = buildUnsignedUserOp({
      sender: '0x1111111111111111111111111111111111111111',
      callData: '0x1234',
      nonce: 3n,
      scheme: 'sphincs-c7',
      maxFeePerGas: 100_000_000n,
      maxPriorityFeePerGas: 10_000_000n,
    });
    const rpc = serializeUserOpV07(op);
    expect(rpc.verificationGasLimit).toBe('0x3d090'); // 250,000
    expect(rpc.callGasLimit).toBe('0x30d40'); // 200,000
    expect(rpc.preVerificationGas).toBe('0x1d4c0'); // 120,000
    expect(rpc.accountGasLimits).toBeUndefined();
    expect(rpc.signature).toBe(dummySignatureForScheme('sphincs-c7'));
    expect((rpc.signature!.length - 2) / 2).toBe(3704);

    const packed = packUserOperation(op);
    expect(packed.accountGasLimits).toHaveLength(66);
    expect(packed.gasFees).toHaveLength(66);
  });
});

describe('ZkAceProver v2', () => {
  it('defaults to SPHINCS- C7, binds account-scoped pqUserOpMessage, and destroys session', async () => {
    const destroy = vi.fn();
    const commitment = ('0x' + 'aa'.repeat(32)) as `0x${string}`;
    const signature = ('0x' + 'bb'.repeat(3704)) as `0x${string}`;
    const sign_user_op = vi.fn(() => signature);

    class MockSphincsSession {
      constructor(_seed: Uint8Array) {}
      commitment() {
        return commitment;
      }
      sign_user_op(chainId: bigint, nonce: bigint, hash: string) {
        return sign_user_op(chainId, nonce, hash);
      }
      destroy() {
        destroy();
      }
    }

    const prover = new ZkAceProver();
    await prover.initSphincs({ SphincsSession: MockSphincsSession });

    const account = '0x1111111111111111111111111111111111111111' as const;
    const userOpHash = ('0x' + '12'.repeat(32)) as `0x${string}`;
    const res = await prover.authorizeUserOp(
      {
        secret: ('0x' + '42'.repeat(64)) as `0x${string}`,
        chainId: 42161n,
        nonce: 0n,
        account,
        guardian: ZERO_ADDRESS,
        authEpoch: 3n,
      },
      userOpHash,
    );

    expect(res.scheme).toBe('sphincs-c7');
    expect(res.idCom).toBe(commitment);
    expect(res.byteLength).toBe(3704);
    expect(destroy).toHaveBeenCalledTimes(1);
    expect(sign_user_op).toHaveBeenCalledWith(
      42161n,
      0n,
      computePqUserOpMessage(account, ZERO_ADDRESS, 3n, userOpHash),
    );
  });

  it('supports optional True-ZK STARK v2 module with exact string u64 serialization (> 2^53 safe)', async () => {
    const generate = vi.fn(() =>
      JSON.stringify({
        proof: '0x' + 'cc'.repeat(24520),
        id_com: '0x' + 'dd'.repeat(32),
        proof_bytes: 24520,
      }),
    );
    const prover = new ZkAceProver();
    await prover.initStark({ generate_stark_v2_proof: generate });

    const bigNonce = 9007199254740999n; // > Number.MAX_SAFE_INTEGER
    const res = await prover.authorizeUserOp(
      {
        secret: ('0x' + '42'.repeat(32)) as `0x${string}`,
        chainId: 8453n,
        account: '0x1111111111111111111111111111111111111111',
        nonce: bigNonce,
        scheme: 'stark-v2',
      },
      ('0x' + 'ee'.repeat(32)) as `0x${string}`,
    );

    expect(res.scheme).toBe('stark-v2');
    expect(res.byteLength).toBe(24520);
    const payload = JSON.parse(generate.mock.calls[0][0]);
    expect(payload.chain_id).toBe('8453');
    expect(payload.nonce).toBe('9007199254740999');
    expect(payload.user_op_hash).toBe(computePqUserOpMessage(
      '0x1111111111111111111111111111111111111111', ZERO_ADDRESS, 0n, ('0x' + 'ee'.repeat(32)) as `0x${string}`,
    ));
  });

  it('rejects truncated 8-byte secrets on STARK v2', async () => {
    const prover = new ZkAceProver();
    await prover.initStark({ generate_stark_v2_proof: vi.fn() });

    await expect(
      prover.authorizeUserOp(
        {
          account: '0x1111111111111111111111111111111111111111',
          secret: '0x1111111111111111',
          chainId: 42161n,
          nonce: 0n,
          scheme: 'stark-v2',
        },
        ('0x' + 'ee'.repeat(32)) as `0x${string}`,
      ),
    ).rejects.toThrow('32 bytes');
  });

  it('packs 2-of-2 Hybrid SPHINCS- C7 + EIP-712 65B ECDSA cosignatures (3,769 bytes)', async () => {
    const commitment = ('0x' + 'aa'.repeat(32)) as `0x${string}`;
    const pqSig = ('0x' + 'bb'.repeat(3704)) as `0x${string}`;
    const ecSig = ('0x' + '33'.repeat(64) + '1b') as `0x${string}`;
    const signSpy = vi.fn(() => pqSig);
    const prover = new ZkAceProver();
    await prover.initSphincs({
      SphincsSession: class {
        commitment() {
          return commitment;
        }
        sign_user_op(c: bigint, n: bigint, m: string) {
          return signSpy(c, n, m);
        }
        destroy() {}
      },
    });

    const sender = '0x1111111111111111111111111111111111111111' as const;
    const guardian = '0x2222222222222222222222222222222222222222' as const;
    const userOpHash = ('0x' + '12'.repeat(32)) as `0x${string}`;

    const guardianSigner = vi.fn(async (typedData) => {
      expect(typedData.domain.name).toBe('ZK-ACE Vault');
      expect(typedData.domain.version).toBe('2');
      expect(typedData.domain.chainId).toBe(42161n);
      expect(typedData.domain.verifyingContract).toBe(sender);
      expect(typedData.primaryType).toBe('HybridUserOp');
      expect(typedData.message).toEqual({ userOpHash, zkNonce: 0n, authEpoch: 2n });
      const json = JSON.parse(serializeTypedDataForEip1193(typedData));
      expect(json.types.EIP712Domain).toHaveLength(4);
      expect(json.message.authEpoch).toBe('2');
      return ecSig;
    });

    const op = await buildZkAceUserOp({
      sender,
      callData: '0x1234',
      userOpHash,
      witness: {
        secret: ('0x' + '42'.repeat(64)) as `0x${string}`,
        chainId: 42161n,
        nonce: 0n,
        guardian,
        authEpoch: 2n,
      },
      prover,
      hybridGuardianSigner: guardianSigner,
    });

    expect(signSpy).toHaveBeenCalledWith(
      42161n,
      0n,
      computePqUserOpMessage(sender, guardian, 2n, userOpHash),
    );
    expect(guardianSigner).toHaveBeenCalledTimes(1);
    expect((op.signature.length - 2) / 2).toBe(3769);
    expect(op.signature).toBe(packHybridSignature(pqSig, ecSig));
    expect((dummySignatureForScheme('sphincs-c7', true).length - 2) / 2).toBe(3769);

    const td1271 = buildHybridEip1271TypedData({
      chainId: 42161n,
      account: sender,
      hash: userOpHash,
      authEpoch: 2n,
    });
    expect(td1271.primaryType).toBe('HybridEip1271');
    expect(computePqEip1271Message(guardian, 2n, userOpHash)).not.toBe(
      computePqEip1271Message(ZERO_ADDRESS, 3n, userOpHash),
    );
    const prefix = ('0x' + '33'.repeat(64)) as `0x${string}`;
    expect(packHybridSignature(pqSig, (prefix + '00') as `0x${string}`)).toBe(pqSig + prefix.slice(2) + '1b');
    expect(packHybridSignature(pqSig, (prefix + '01') as `0x${string}`)).toBe(pqSig + prefix.slice(2) + '1c');
    expect(() => packHybridSignature(pqSig, (prefix + 'cc') as `0x${string}`)).toThrow('recovery byte');
    expect(() => packHybridSignature(pqSig, '0x1234')).toThrow('strictly 65 bytes');
  });

  it('encodes execute and atomic executeBatch calldata with exact BaseAccount selectors', () => {
    const targetA = '0x1111111111111111111111111111111111111111' as const;
    const targetB = '0x2222222222222222222222222222222222222222' as const;

    const single = encodeExecute(targetA, 1000n, '0xdeadbeef');
    expect(single.slice(0, 10)).toBe('0xb61d27f6'); // execute(address,uint256,bytes)

    const batch = encodeExecuteBatch([
      { target: targetA, value: 0n, data: '0x095ea7b3' },
      { target: targetB, value: 500n, data: '0x' },
    ]);
    expect(batch.slice(0, 10)).toBe('0x34fcd5be'); // executeBatch((address,uint256,bytes)[])
    expect(() => encodeExecuteBatch([])).toThrow('at least one call');
  });

  it('signs EIP-1271 digests for SPHINCS- C7 (Pure-PQ + 2-of-2 Hybrid) and STARK v2', async () => {
    const commitment = ('0x' + 'aa'.repeat(32)) as `0x${string}`;
    const pqSig = ('0x' + 'bb'.repeat(3704)) as `0x${string}`;
    const starkSig = ('0x' + 'dd'.repeat(24392)) as `0x${string}`;
    const ecSig = ('0x' + '33'.repeat(64) + '1b') as `0x${string}`;
    const destroy = vi.fn();
    const sign1271Sphincs = vi.fn(() => pqSig);
    const sign1271Stark = vi.fn(() => starkSig);

    const prover = new ZkAceProver();
    await prover.initSphincs({
      SphincsSession: class {
        commitment() {
          return commitment;
        }
        sign_eip1271(c: bigint, acct: string, d: string) {
          return sign1271Sphincs(c, acct, d);
        }
        destroy() {
          destroy();
        }
      },
    });
    await prover.initStark({
      generate_stark_v2_eip1271_proof: sign1271Stark,
      compute_stark_v2_commitment: () => commitment,
    });

    const account = '0x1111111111111111111111111111111111111111' as const;
    const guardian = '0x2222222222222222222222222222222222222222' as const;
    const hash = ('0x' + '99'.repeat(32)) as `0x${string}`;

    const hybridRes = await buildEip1271Signature({
      account,
      hash,
      witness: {
        secret: ('0x' + '42'.repeat(64)) as `0x${string}`,
        chainId: 42161n,
        guardian,
        authEpoch: 5n,
      },
      prover,
      hybridGuardianSigner: async (td) => {
        expect(td.primaryType).toBe('HybridEip1271');
        expect(td.message).toEqual({ hash, authEpoch: 5n });
        return ecSig;
      },
    });

    expect(sign1271Sphincs).toHaveBeenCalledWith(
      42161n,
      account,
      computePqEip1271Message(guardian, 5n, hash),
    );
    expect(destroy).toHaveBeenCalledTimes(1);
    expect(hybridRes.byteLength).toBe(3769);
    expect(hybridRes.signature).toBe(packHybridSignature(pqSig, ecSig));

    const starkRes = await buildEip1271Signature({
      account,
      hash,
      witness: {
        secret: ('0x' + '42'.repeat(32)) as `0x${string}`,
        chainId: 8453n,
        scheme: 'stark-v2',
        guardian: ZERO_ADDRESS,
        authEpoch: 1n,
      },
      prover,
    });
    expect(sign1271Stark).toHaveBeenCalledWith(
      '0x' + '42'.repeat(32),
      8453n,
      account,
      computePqEip1271Message(ZERO_ADDRESS, 1n, hash),
    );
    expect(starkRes.scheme).toBe('stark-v2');
    expect(starkRes.byteLength).toBe(24392);
  });
});

describe('ZkAcePaymaster (ERC-7677 + legacy fallback)', () => {
  it('supports ERC-7677 pm_getPaymasterStubData & pm_getPaymasterData, falls back on -32601, and checks HTTP errors', async () => {
    const baseOp = buildUnsignedUserOp({
      sender: '0x1111111111111111111111111111111111111111',
      callData: '0x1234',
      nonce: 0n,
      maxFeePerGas: 100_000_000n,
      maxPriorityFeePerGas: 10_000_000n,
    });
    const pmAddr = '0x7777777777777777777777777777777777777777' as const;

    const fetchMock = vi.fn(async (_url: string, init: RequestInit) => {
      const body = JSON.parse(String(init.body));
      if (body.method === 'pm_getPaymasterStubData') {
        expect(body.params[2]).toBe('0xa4b1'); // 42161
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: {
              paymaster: pmAddr,
              paymasterData: '0xabcd',
              paymasterVerificationGasLimit: '0x186a0',
              paymasterPostOpGasLimit: '0xc350',
              isFinal: false,
            },
          }),
          { status: 200 },
        );
      }
      if (body.method === 'pm_getPaymasterData') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: {
              paymaster: pmAddr,
              paymasterData: '0xdeadbeef',
              paymasterVerificationGasLimit: '0x186a0',
              paymasterPostOpGasLimit: '0xc350',
            },
          }),
          { status: 200 },
        );
      }
      return new Response('unexpected', { status: 500 });
    });

    vi.stubGlobal('fetch', fetchMock);
    try {
      const pm = new ZkAcePaymaster({ url: 'https://paymaster.example/rpc', chainId: 42161n });
      const stub = await pm.getPaymasterStubData(baseOp);
      expect(stub.isFinal).toBe(false);
      expect(stub.userOp.paymaster).toBe(pmAddr);
      expect(stub.userOp.paymasterVerificationGasLimit).toBe(100_000n);

      const finalOp = await pm.getPaymasterData(stub.userOp);
      expect(finalOp.paymasterData).toBe('0xdeadbeef');

      // Fallback on -32601 to legacy pm_sponsorUserOperation
      fetchMock.mockImplementationOnce(
        async () =>
          new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              error: { code: -32601, message: 'Method not found' },
            }),
            { status: 200 },
          ),
      );
      fetchMock.mockImplementationOnce(async (_url: string, init: RequestInit) => {
        const body = JSON.parse(String(init.body));
        expect(body.method).toBe('pm_sponsorUserOperation');
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: { paymaster: pmAddr, paymasterData: '0x1122' },
          }),
          { status: 200 },
        );
      });
      const fallbackOp = await pm.sponsorUserOp(baseOp);
      expect(fallbackOp.paymasterData).toBe('0x1122');

      // Non-200 HTTP response fails closed
      fetchMock.mockImplementationOnce(async () => new Response('upstream error', { status: 502 }));
      await expect(pm.getPaymasterData(baseOp)).rejects.toThrow('HTTP 502');
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('M-of-N Post-Quantum Multisig Helpers (PqMultisigValidator)', () => {
  it('canonically sorts signers, encodes exact 7,508B 2-of-3 SPHINCS- C7 calldata, and rejects duplicates', () => {
    const c2 = ('0x' + '33'.repeat(32)) as `0x${string}`;
    const c0 = ('0x' + '11'.repeat(32)) as `0x${string}`;
    const c1 = ('0x' + '22'.repeat(32)) as `0x${string}`;

    const sorted = sortAndValidateSigners([c2, c0, c1]);
    expect(sorted).toEqual([c0, c1, c2]);

    const idCom = computeMultisigCommitment(2, sorted);
    expect(idCom).toHaveLength(66);
    expect(computeMultisigUserOpMessage(idCom, c0)).not.toBe(computeMultisigEip1271Message(idCom, c0));

    const sig0 = ('0x' + 'aa'.repeat(3704)) as `0x${string}`;
    const sig2 = ('0x' + 'bb'.repeat(3704)) as `0x${string}`;
    // Pass partials out-of-order; encoder must canonically sort by signerIndex
    const encoded = encodeMultisigSignature({
      threshold: 2,
      sortedSigners: sorted,
      partials: [
        { signerIndex: 2, signature: sig2 },
        { signerIndex: 0, signature: sig0 },
      ],
    });
    expect((encoded.length - 2) / 2).toBe(7508);
    expect(encoded.slice(0, 6)).toBe('0x0203'); // threshold=2, numSigners=3

    const dummy = dummyMultisigSignature(2, sorted, 3704, true);
    expect((dummy.length - 2) / 2).toBe(7508 + 65);

    expect(() =>
      encodeMultisigSignature({
        threshold: 2,
        sortedSigners: sorted,
        partials: [
          { signerIndex: 0, signature: sig0 },
          { signerIndex: 0, signature: sig0 },
        ],
      }),
    ).toThrow('Duplicate partial signature');
  });
});

describe('ZkAceEip1193Provider (EIP-1193 + EIP-5792 wallet_sendCalls + EIP-6963)', () => {
  it('handles eth_accounts, eth_chainId, wallet_sendCalls (executeBatch), personal_sign, and EIP-6963 discovery', async () => {
    const account = '0x1111111111111111111111111111111111111111' as const;
    const targetA = '0x2222222222222222222222222222222222222222' as const;
    const targetB = '0x3333333333333333333333333333333333333333' as const;
    const fakeOpHash = ('0x' + '77'.repeat(32)) as `0x${string}`;
    const fakePqSig = ('0x' + 'ee'.repeat(3704)) as `0x${string}`;

    const bundler = {
      estimateUserOperationGas: vi.fn(async () => ({
        callGasLimit: 150_000n,
        verificationGasLimit: 250_000n,
        preVerificationGas: 120_000n,
      })),
      submitUserOp: vi.fn(async (op) => {
        // Multi-call wallet_sendCalls must encode executeBatch selector 0x34fcd5be
        expect(op.callData.slice(0, 10)).toBe('0x34fcd5be');
        expect(op.signature).toBe(fakePqSig);
        return fakeOpHash;
      }),
      getUserOperationReceipt: vi.fn(async () => ({ success: true, receipt: { transactionHash: '0x' + '99'.repeat(32) } })),
    } as unknown as ZkAceBundlerClient;

    const signEip1271 = vi.fn(async ({ hash, authEpoch }) => {
      expect(hash).toHaveLength(66);
      expect(authEpoch).toBe(3n);
      return fakePqSig;
    });

    const provider = new ZkAceEip1193Provider({
      chainId: 42161n,
      account,
      authEpoch: 3n,
      bundler,
      getUserOpHash: async () => fakeOpHash,
      signUserOp: async () => fakePqSig,
      signEip1271,
    });

    expect(await provider.request({ method: 'eth_accounts' })).toEqual([account]);
    expect(await provider.request({ method: 'eth_chainId' })).toBe('0xa4b1');

    const caps = (await provider.request({ method: 'wallet_getCapabilities' })) as any;
    expect(caps['0xa4b1'].atomic.status).toBe('supported');

    const batchRes = (await provider.request({
      method: 'wallet_sendCalls',
      params: [
        {
          chainId: '0xa4b1',
          calls: [
            { to: targetA, value: '0x0', data: '0x095ea7b3' },
            { to: targetB, value: '0x10', data: '0x' },
          ],
        },
      ],
    })) as { id: string };
    expect(batchRes.id).toBe(fakeOpHash);

    const status = (await provider.request({
      method: 'wallet_getCallsStatus',
      params: [fakeOpHash],
    })) as any;
    expect(status.status).toBe(200);
    expect(status.atomic).toBe(true);

    const sig = await provider.request({ method: 'personal_sign', params: ['Hello PQ', account] });
    expect(sig).toBe(fakePqSig);
    expect(signEip1271).toHaveBeenCalledTimes(1);

    // EIP-6963 announcement & request handshake
    const target = new EventTarget();
    const announced: any[] = [];
    target.addEventListener('eip6963:announceProvider', (e: any) => announced.push(e.detail));
    const unsub = registerZkAceEip6963Provider(provider, undefined, target);
    expect(announced).toHaveLength(1);
    expect(announced[0].info.rdns).toBe('io.zkace.vault');
    target.dispatchEvent(new Event('eip6963:requestProvider'));
    expect(announced).toHaveLength(2);
    unsub();
  });
});

describe('ZkAceSafeGuard SDK Helpers (Safe v1.3/v1.4/v1.5 PQ Deadbolt)', () => {
  it('computes domain-separated digests, encodes guard calldata, and builds air-gapped CLI requests', () => {
    const safe = '0x4444444444444444444444444444444444444444' as const;
    const validator = '0x5509c61adFE7Fe3af7086a8cc3f62189650E1f09' as const;
    const idCom = ('0x' + '11'.repeat(32)) as `0x${string}`;
    const txHash = ('0x' + '22'.repeat(32)) as `0x${string}`;
    const pqSig = ('0x' + 'ab'.repeat(3704)) as `0x${string}`;

    expect(SAFE_GUARD_INTERFACE_ID).toBe('0xe6d7a83a');
    expect(ZK_ACE_SAFE_GUARD_ADDRESS).toBe('0x16EAb710228C84051Bb1edA6d6E683DFC4A7794D');

    const msgArb = computeSafeApprovalMessage({
      chainId: 42161n,
      guard: ZK_ACE_SAFE_GUARD_ADDRESS,
      safe,
      pqEpoch: 1n,
      safeTxHash: txHash,
    });
    const msgBase = computeSafeApprovalMessage({
      chainId: 8453n,
      guard: ZK_ACE_SAFE_GUARD_ADDRESS,
      safe,
      pqEpoch: 1n,
      safeTxHash: txHash,
    });
    const msgEp2 = computeSafeApprovalMessage({
      chainId: 42161n,
      guard: ZK_ACE_SAFE_GUARD_ADDRESS,
      safe,
      pqEpoch: 2n,
      safeTxHash: txHash,
    });
    const popMsg = computeSafePopMessage({
      chainId: 42161n,
      guard: ZK_ACE_SAFE_GUARD_ADDRESS,
      safe,
      nextEpoch: 1n,
      validator,
      idCom,
    });
    // Cross-chain, cross-epoch, and PoP vs approval domain separation
    expect(msgArb).toBe('0xb4f631493863c1017e127c257d2797d906ec79c2854a5d7f742b7059ef11cee7');
    expect(popMsg).toBe('0xbe0963cbdd5488de6406ed5277beb35537f914518a6b6b84b558f282d92de8b7');
    expect(msgArb).not.toBe(msgBase);
    expect(msgArb).not.toBe(msgEp2);
    expect(msgArb).not.toBe(popMsg);

    // Selectors match Solidity ABI
    expect(encodeSafeSetGuard(ZK_ACE_SAFE_GUARD_ADDRESS).slice(0, 10)).toBe('0xe19a9dd9');
    expect(encodeSafeGuardEnable(validator, idCom, pqSig).startsWith('0x')).toBe(true);
    expect(encodeSafeGuardDisable().length).toBe(10);
    expect(encodeSafeGuardRevoke().length).toBe(10);
    expect(encodeApproveTxHash(safe, txHash, pqSig).startsWith('0x')).toBe(true);
    expect(
      encodeApproveAndExec({
        safe,
        to: safe,
        value: 0n,
        data: '0x',
        operation: 0,
        safeTxGas: 0n,
        baseGas: 0n,
        gasPrice: 0n,
        gasToken: ZERO_ADDRESS,
        refundReceiver: ZERO_ADDRESS,
        safeSignatures: ('0x' + 'cc'.repeat(65)) as `0x${string}`,
        pqSig,
      }).startsWith('0x'),
    ).toBe(true);

    const popReq = buildSafeGuardPopRequest({
      chainId: 42161,
      safe,
      validator,
      nextEpoch: 1,
      idCom,
      summary: 'Enable PQ guard',
    });
    expect(popReq.schema).toBe('zkace-signing-request/2');
    expect(popReq.kind).toBe('safeguard-pop');
    expect(popReq.guardAddress).toBe(ZK_ACE_SAFE_GUARD_ADDRESS);

    const appReq = buildSafeGuardApproveRequest({
      chainId: 42161,
      safe,
      pqEpoch: 1,
      safeTxHash: txHash,
    });
    expect(appReq.kind).toBe('safeguard-approve');
    expect(appReq.digest).toBe(txHash);
  });
});
