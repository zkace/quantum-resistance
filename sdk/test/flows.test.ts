import { afterEach, expect, it, vi } from 'vitest';
import { getUserOperationHash } from 'viem/account-abstraction';
import type { Hex } from 'viem';
import {
  SubmissionUncertain, ZkAceBundlerClient, ZkAceEip1193Provider, ZkAcePaymaster, ZkAceProver,
  buildSafeGuardApproveRequest, buildSafeGuardPopRequest, computeMultisigCommitment,
  buildUnsignedUserOp, buildHybridUserOpTypedData, serializeTypedDataForEip1193,
  normalizeGuardianSignature, packHybridSignature,
  buildAccountSigningRequest, computeUserOpHashV07, ENTRYPOINT_V07, encodeExecute, packUserOperation, serializeUserOpV07, type ZkAceProviderConfig,
} from '../src/index.js';

const address = '0x1111111111111111111111111111111111111111';
const target = '0x2222222222222222222222222222222222222222';
const op = ('0x' + 'aa'.repeat(32)) as Hex;
const tx = ('0x' + 'bb'.repeat(32)) as Hex;
const batch = { method: 'wallet_sendCalls', params: [{ calls: [{ to: target }] }] };
const receipt = { userOpHash: op, success: true, receipt: { transactionHash: tx } };
const status = { method: 'wallet_getCallsStatus', params: [op] };
afterEach(() => vi.unstubAllGlobals());

function setup(overrides: Partial<ZkAceProviderConfig> = {}) {
  const sign = vi.fn(async () => '0x1234' as Hex);
  const bundler = {
    estimateUserOperationGas: vi.fn(async () => ({
      callGasLimit: 150000n, verificationGasLimit: 12000n, preVerificationGas: 125000n,
    })),
    submitUserOp: vi.fn(async () => op),
    waitForReceipt: vi.fn(async () => receipt),
    getUserOperationReceipt: vi.fn(async () => receipt),
  };
  const provider = new ZkAceEip1193Provider({
    chainId: 1n, account: address, zkNonce: 11n, epNonce: 7n,
    getUserOpHash: async () => op, signEip1271: sign, signUserOp: sign,
    bundler: bundler as unknown as ZkAceBundlerClient, ...overrides,
  });
  return { provider, bundler, sign };
}

it('serializes concurrent sends, increments seeded nonces only after acceptance, and retires initCode', async () => {
  const { provider, bundler, sign } = setup({ factory: target, factoryData: '0x1234' });
  bundler.submitUserOp.mockRejectedValueOnce(new Error('declined'));
  await expect(provider.request(batch)).rejects.toThrow('declined');
  await Promise.all([provider.request(batch), provider.request(batch)]);
  expect(sign.mock.calls.map(([arg]: any[]) => [arg.userOp.nonce, arg.zkNonce, arg.userOp.factory]))
    .toEqual([[7n, 11n, target], [7n, 11n, target], [8n, 12n, null]]);
});

it('returns a transaction hash only after successful inclusion and keeps the batch id separate', async () => {
  const { provider, bundler } = setup();
  const request = { method: 'eth_sendTransaction', params: [{ from: address, to: target }] };
  expect(await provider.request(request)).toBe(tx);
  expect(await provider.request(batch)).toEqual({ id: op });
  bundler.waitForReceipt.mockResolvedValueOnce({ ...receipt, success: false });
  await expect(provider.request(request)).rejects.toThrow('failed');
  await expect(provider.request({ ...request, params: [{ from: target, to: address }] })).rejects.toThrow('account');
  await expect(provider.request({ ...request, params: [{ to: address, data: 'xyz' }] })).rejects.toThrow('data');
});

it('probes once for a pending batch, exposes RPC failures and distinguishes confirmed execution failures', async () => {
  const realClient = new ZkAceBundlerClient({ url: 'https://offline.invalid', chainId: 1n });
  const { provider } = setup({ bundler: realClient });
  const rpc = vi.fn()
    .mockResolvedValueOnce(Response.json({ result: null }))
    .mockResolvedValueOnce(Response.json({ error: { message: 'busy' } }))
    .mockResolvedValueOnce(Response.json({ result: { ...receipt, success: false } }))
    .mockResolvedValueOnce(Response.json({ result: { receipt: {} } }));
  vi.stubGlobal('fetch', rpc);
  await expect(provider.request(status)).resolves.toMatchObject({ status: 100 });
  expect(rpc).toHaveBeenCalledTimes(1);
  await expect(provider.request(status)).rejects.toThrow('busy');
  await expect(provider.request(status)).resolves.toMatchObject({ status: 500, receipts: [{ transactionHash: tx, status: '0x0' }] });
  await expect(provider.request(status)).rejects.toThrow('receipt');
});

it('rejects absent sponsorship instead of continuing with a stub or an unsponsored op', async () => {
  const client = new ZkAcePaymaster({ url: 'https://offline.invalid', chainId: 1n });
  const unsigned = buildUnsignedUserOp({ sender: address, callData: '0x', nonce: 0n, maxFeePerGas: 3n, maxPriorityFeePerGas: 1n });
  vi.stubGlobal('fetch', vi.fn(async () => Response.json({ result: null })));
  await expect(client.getPaymasterData({ ...unsigned, paymaster: target, paymasterData: '0x12' })).rejects.toThrow('sponsorship');
  const { provider, sign } = setup({ paymaster: client });
  await expect(provider.request(batch)).rejects.toThrow('sponsorship');
  expect(sign).not.toHaveBeenCalled();
});

it('requires account binding even when the prover is called directly from JavaScript', async () => {
  const prover = new ZkAceProver();
  await expect(prover.authorizeUserOp({ chainId: 1n, nonce: 0n } as any, op)).rejects.toThrow('account');
});

it('normalizes signer order and preserves exact uint64 Guard epochs in offline JSON', () => {
  const params = { safe: address, chainId: 1, multisig: { threshold: 2, signers: [tx, op] } };
  const pop = buildSafeGuardPopRequest({
    ...params, validator: target, nextEpoch: 9007199254740993n, idCom: computeMultisigCommitment(2, [op, tx]),
  });
  expect(JSON.parse(JSON.stringify(pop)).authEpoch).toBe('9007199254740993');
  expect(pop.multisig?.signers).toEqual([op, tx]);
  expect(() => buildSafeGuardPopRequest({ ...params, validator: target, nextEpoch: 1, idCom: tx })).toThrow('commitment');
  expect(() => buildSafeGuardApproveRequest({ ...params, pqEpoch: 2 ** 54, safeTxHash: tx })).toThrow('exact');
});

it('keeps estimated gas for legacy sponsorship and rejects a changed or unfinished sponsor', async () => {
  const client = new ZkAcePaymaster({ url: 'https://offline.invalid', chainId: 1n });
  const { provider, bundler } = setup({ paymaster: client });
  const missing = () => Response.json({ error: { code: -32601, message: 'unsupported method' } });
  const rpc = vi.fn().mockResolvedValueOnce(missing()).mockResolvedValueOnce(missing())
    .mockResolvedValueOnce(Response.json({ result: { paymaster: target, paymasterData: '0xab' } }));
  vi.stubGlobal('fetch', rpc);
  await provider.request(batch);
  const legacy = JSON.parse(rpc.mock.calls[2][1].body);
  expect(legacy.method).toBe('pm_sponsorUserOperation');
  expect(BigInt(legacy.params[0].callGasLimit)).toBe(150000n);
  const userOp = (bundler.submitUserOp.mock.calls[0] as any)[0];
  expect(userOp.paymasterVerificationGasLimit).toBe(100000n);
  for (const bad of [{ paymaster: address }, { isFinal: false }, { paymasterPostOpGasLimit: -1 }]) {
    rpc.mockResolvedValueOnce(Response.json({ result: { paymasterData: '0xab', ...bad } }));
    await expect(client.getPaymasterData(userOp)).rejects.toThrow();
  }
});

it('refuses inexact wei, mismatched chain settings and unsupported required capabilities before signing', async () => {
  const { provider, sign } = setup();
  await expect(provider.request({ method: batch.method, params: [{ calls: [{ to: target, value: 2 ** 60 }] }] }))
    .rejects.toThrow('exact');
  await expect(provider.request({ method: batch.method, params: [{ ...batch.params[0], capabilities: { paymasterService: {} } }] }))
    .rejects.toThrow('capability');
  expect(() => setup({ bundler: new ZkAceBundlerClient({ url: 'https://offline.invalid', chainId: 2n }) })).toThrow('chainId');
  expect(sign).not.toHaveBeenCalled();
});

it('rejects incomplete factory information consistently before signing, hashing or submitting', () => {
  const args = { sender: address, callData: '0x' as Hex, nonce: 0n, maxFeePerGas: 2n, maxPriorityFeePerGas: 1n };
  const unsigned = buildUnsignedUserOp(args);
  expect(() => buildUnsignedUserOp({ ...args, factory: target })).toThrow('factory');
  expect(() => packUserOperation({ ...unsigned, factory: target })).toThrow('factory');
  expect(() => serializeUserOpV07({ ...unsigned, factoryData: '0xaa' })).toThrow('factory');
});

it('preserves the typed-data chain ID and reports the WASM counter limit instead of wrapping', async () => {
  const chainId = 9007199254740993n;
  const td = buildHybridUserOpTypedData({ chainId, account: address, userOpHash: op, zkNonce: 0n, authEpoch: 0n });
  expect(JSON.parse(serializeTypedDataForEip1193(td)).domain.chainId).toBe(chainId.toString());
  const prover = new ZkAceProver();
  await prover.init({ compute_sphincs_commitment: vi.fn() });
  expect(prover.isReady()).toBe(false);
  await expect(prover.authorizeUserOp({ account: address, chainId, nonce: 1n << 64n, secret: '0x' }, op))
    .rejects.toThrow('uint64');
});

it('preserves sponsor gas limits when getPaymasterStubData returns isFinal: true', async () => {
  const client = new ZkAcePaymaster({ url: 'https://offline.invalid', chainId: 1n });
  const { provider, bundler } = setup({ paymaster: client });
  const rpc = vi.fn().mockResolvedValueOnce(
    Response.json({
      result: {
        paymaster: target,
        paymasterData: '0xbeef',
        isFinal: true,
        callGasLimit: '0x33333',
        verificationGasLimit: '0x44444',
        preVerificationGas: '0x55555',
      },
    }),
  );
  vi.stubGlobal('fetch', rpc);
  await provider.request(batch);
  // Must NOT call pm_getPaymasterData after isFinal: true
  expect(rpc).toHaveBeenCalledTimes(1);
  const submitted = (bundler.submitUserOp.mock.calls[0] as any)[0];
  expect(submitted.callGasLimit).toBe(0x33333n);
  expect(submitted.verificationGasLimit).toBe(0x44444n);
  expect(submitted.preVerificationGas).toBe(0x55555n);
  expect(submitted.paymasterData).toBe('0xbeef');
});

it('recovers from a dropped counterfactual deployment op and handles non-hex 0x strings in personal_sign', async () => {
  const getCode = vi.fn().mockResolvedValueOnce('0x').mockResolvedValueOnce('0x6001');
  const { provider, bundler } = setup({ factory: target, factoryData: '0x1234', getCode });
  await provider.request(batch);
  bundler.getUserOperationReceipt.mockResolvedValueOnce(null);
  await expect(provider.request(batch)).rejects.toThrow('still pending');

  // Reconcile when on-chain code is observed via getCode
  bundler.getUserOperationReceipt.mockResolvedValueOnce(null);
  expect(await provider.reconcileDeployment()).toBe(true);
  await expect(provider.request(batch)).resolves.toEqual({ id: op });

  // clearPendingDeployment allows retry when an op was dropped
  const { provider: p2, bundler: b2 } = setup({ factory: target, factoryData: '0x1234' });
  await p2.request(batch);
  b2.getUserOperationReceipt.mockResolvedValueOnce(null);
  await expect(p2.request(batch)).rejects.toThrow('still pending');
  p2.clearPendingDeployment(false);
  await expect(p2.request(batch)).resolves.toEqual({ id: op });
  expect(b2.submitUserOp.mock.calls.map(([arg]: any[]) => [arg.nonce, arg.factory]))
    .toEqual([[7n, target], [7n, target]]);

  // Even-length plaintext starting with "0x" must hash as UTF-8, not throw as invalid hex
  const sig = await provider.request({ method: 'personal_sign', params: ['0xHello!', address] });
  expect(sig).toBe('0x1234');
});


it('restores both seeded nonces after a confirmed drop and retires factory data from a status lookup', async () => {
  const { provider, sign, bundler } = setup({ factory: target, factoryData: '0x1234' });
  await provider.request(batch);
  provider.clearPendingDeployment();
  await provider.request(batch);
  bundler.getUserOperationReceipt.mockResolvedValueOnce({ ...receipt, success: false });
  await expect(provider.request(status)).resolves.toMatchObject({ status: 500, receipts: [{ transactionHash: tx, status: '0x0' }] });
  await provider.request(batch);
  expect(sign.mock.calls.map(([arg]: any[]) => [arg.userOp.nonce, arg.zkNonce, arg.userOp.factory]))
    .toEqual([[7n, 11n, target], [7n, 11n, target], [8n, 12n, null]]);
  expect(bundler.getUserOperationReceipt).toHaveBeenCalledTimes(1);
});

it('uses the code reader during bundler outages and keeps callback nonces host-owned', async () => {
  const epNonce = vi.fn().mockResolvedValueOnce(5n).mockResolvedValueOnce(9n);
  const getCode = vi.fn().mockResolvedValueOnce('0x').mockResolvedValueOnce('0x6001');
  const { provider, sign, bundler } = setup({ factory: target, factoryData: '0x1234', epNonce, getCode });
  await provider.request(batch);
  bundler.getUserOperationReceipt.mockRejectedValue(new Error('unavailable'));
  await expect(provider.reconcileDeployment()).rejects.toThrow('unavailable');
  await provider.request(batch);
  expect(sign.mock.calls.map(([arg]: any[]) => [arg.userOp.nonce, arg.userOp.factory]))
    .toEqual([[5n, target], [9n, null]]);
});

it('respects transaction input and declines conflicting data or per-call requirements before signing', async () => {
  const { provider, sign } = setup();
  const tx = { to: target, input: '0xaabb' };
  await expect(provider.request({ method: 'eth_sendTransaction', params: [{ ...tx, data: '0x' }] }))
    .rejects.toThrow('disagree');
  await expect(provider.request({ method: batch.method, params: [{
    calls: [{ to: target, capabilities: { unsupported: {} } }],
  }] })).rejects.toThrow('capability');
  expect(sign).not.toHaveBeenCalled();
  await provider.request({ method: 'eth_sendTransaction', params: [tx] });
  expect(sign).toHaveBeenCalledWith(expect.objectContaining({
    userOp: expect.objectContaining({ callData: encodeExecute(target, 0n, '0xaabb') }),
  }));
});

it('rejects missing or conflicting inclusion evidence from the bundler and accepts non-canonical 1n status', async () => {
  const client = new ZkAceBundlerClient({ url: 'https://offline.invalid', chainId: 1n });
  for (const status of ['0x1', '0x01', '1', 1]) {
    const okResult = { ...receipt, receipt: { transactionHash: tx, status } };
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ result: okResult })));
    await expect(client.getUserOperationReceipt(op)).resolves.toMatchObject({ userOpHash: op, success: true });
  }
  for (const result of [
    { ...receipt, userOpHash: undefined },
    { ...receipt, sender: target },
    { ...receipt, entryPoint: target },
    { ...receipt, receipt: { transactionHash: tx, status: null } },
    { ...receipt, userOpHash: tx },
    { ...receipt, receipt: { transactionHash: tx, status: '0x0' } },
    { ...receipt, receipt: { transactionHash: tx, status: '0x00' } },
    { ...receipt, receipt: { transactionHash: tx, status: 0 } },
    { ...receipt, receipt: { transactionHash: tx, status: '0x2' } },
    { ...receipt, receipt: { transactionHash: tx, status: 'bad' } },
  ]) {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ result })));
    await expect(client.getUserOperationReceipt(op, address)).rejects.toThrow('receipt');
  }
});

it('enforces EIP-2 low-s canonicality and v normalization in packHybridSignature', () => {
  const rOk = '22'.repeat(32);
  const sMaxLow = '7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0';
  const sMinHigh = '7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1';
  const zero32 = '00'.repeat(32);
  const secpN = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';

  expect(normalizeGuardianSignature(`0x${rOk}${sMaxLow}00` as Hex)).toBe(`0x${rOk}${sMaxLow}1b`);
  expect(packHybridSignature('0xaabb', `0x${rOk}${sMaxLow}01` as Hex)).toBe(`0xaabb${rOk}${sMaxLow}1c`);
  expect(() => packHybridSignature('0xaabb', `0x${rOk}${sMinHigh}1b` as Hex)).toThrow(/high-s|EIP-2/i);
  expect(() => packHybridSignature('0xaabb', `0x${rOk}${zero32}1b` as Hex)).toThrow(/invalid or high-s/i);
  expect(() => packHybridSignature('0xaabb', `0x${zero32}${sMaxLow}1b` as Hex)).toThrow(/r value/i);
  expect(() => packHybridSignature('0xaabb', `0x${secpN}${sMaxLow}1b` as Hex)).toThrow(/r value/i);
});

it('matches the installed viem v0.7 hash for a sponsored counterfactual operation without losing large fields', () => {
  const request = {
    ...buildUnsignedUserOp({ sender: address, callData: '0x1234', nonce: (1n << 60n) + 1n,
      maxFeePerGas: 2n, maxPriorityFeePerGas: 1n }),
    factory: target, factoryData: '0x1234', paymaster: address, paymasterData: '0xab',
    paymasterVerificationGasLimit: 40000n, paymasterPostOpGasLimit: 50000n,
  } as const;
  const hash = computeUserOpHashV07(request, 42161n);
  expect(hash).toBe(getUserOperationHash({ userOperation: request, chainId: 42161,
    entryPointAddress: ENTRYPOINT_V07, entryPointVersion: '0.7' }));
  expect(hash).toBe(computeUserOpHashV07({ ...request, signature: '0x1234' }, 42161n));
  expect(hash).not.toBe(computeUserOpHashV07(request, 1n));
  expect(hash).not.toBe(computeUserOpHashV07({ ...request, callGasLimit: request.callGasLimit + 1n }, 42161n));
  for (const change of [{ nonce: -1n }, { paymaster: undefined }, { callGasLimit: 1n << 128n },
    { callData: '0x1' as Hex }, { maxPriorityFeePerGas: 3n }]) {
    expect(() => serializeUserOpV07({ ...request, ...change })).toThrow();
    expect(() => packUserOperation({ ...request, ...change })).toThrow();
  }
});

it('rejects ambiguous numeric gas estimates before signing', async () => {
  const request = buildUnsignedUserOp({ sender: address, callData: '0x', nonce: 0n, maxFeePerGas: 2n, maxPriorityFeePerGas: 1n });
  const bundler = new ZkAceBundlerClient({ url: 'https://example.invalid', chainId: 1n });
  for (const callGasLimit of [null, '0x0', ' ', Number.MAX_SAFE_INTEGER + 1, '-1', String(1n << 128n)]) {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({
      result: { preVerificationGas: '0x1', verificationGasLimit: '0x2', callGasLimit },
    })));
    await expect(bundler.estimateUserOperationGas(request)).rejects.toThrow('callGasLimit');
  }
});

it('rejects inexact account request fields and serializes counters as exact decimal strings', () => {
  const input = { kind: 'userop', vaultAddress: address, chainId: 1, digest: op, authEpoch: 3n, zkNonce: 1n << 61n } as const;
  expect(buildAccountSigningRequest(input)).toMatchObject({ authEpoch: '3', zkNonce: String(1n << 61n) });
  for (const change of [{ authEpoch: 2 }, { zkNonce: 1n << 64n }, { kind: 'unknown' },
    { chainId: 0 }, { digest: '0xa' }, { multisig: { threshold: 2, signers: [op] } }]) {
    expect(() => buildAccountSigningRequest({ ...input, ...change } as any)).toThrow();
  }
});


it('stops queued sends after a lost POST and recovers exactly once on included execution failure', async () => {
  const client = new ZkAceBundlerClient({ url: 'https://offline.invalid', chainId: 1n });
  const { provider, sign } = setup({ bundler: client, factory: target, factoryData: '0x1234' });
  vi.spyOn(client, 'estimateUserOperationGas').mockResolvedValue({
    callGasLimit: 150000n, verificationGasLimit: 12000n, preVerificationGas: 125000n,
  });
  const post = vi.fn()
    .mockRejectedValueOnce(new Error('connection lost'))
    .mockResolvedValueOnce(Response.json({ result: null }))
    .mockResolvedValueOnce(Response.json({ result: { ...receipt, success: false } }))
    .mockResolvedValueOnce(Response.json({ result: receipt }))
    .mockResolvedValueOnce(Response.json({ result: op }));
  vi.stubGlobal('fetch', post);
  const calls = await Promise.allSettled([provider.request(batch), provider.request(batch)]);
  for (const call of calls) {
    expect(call.status).toBe('rejected');
    if (call.status === 'rejected') expect(call.reason).toBeInstanceOf(SubmissionUncertain);
  }
  expect(provider.pendingSubmissionHash).toBe(op);
  expect(post).toHaveBeenCalledTimes(1);
  expect(sign).toHaveBeenCalledTimes(1);
  expect(() => provider.confirmSubmissionDropped(tx)).toThrow(/matching/);
  await expect(provider.request(status)).resolves.toMatchObject({ status: 100 });
  expect(provider.pendingSubmissionHash).toBe(op);
  await expect(provider.request(status)).resolves.toMatchObject({ status: 500 });
  expect(provider.pendingSubmissionHash).toBeUndefined();
  await provider.request(status);
  await provider.request(batch);
  expect(sign.mock.calls.map(([arg]: any[]) => [arg.userOp.nonce, arg.zkNonce, arg.userOp.factory]))
    .toEqual([[7n, 11n, target], [8n, 12n, null]]);
});

it('ignores a stale receipt for the same hash after an explicit drop and a new ambiguous attempt', async () => {
  const { provider, bundler, sign } = setup();
  bundler.submitUserOp.mockResolvedValueOnce(tx).mockRejectedValueOnce(new SubmissionUncertain('lost'));
  await expect(provider.request(batch)).rejects.toThrow(/Unexpected submission hash/);
  let complete!: (value: typeof receipt) => void;
  bundler.getUserOperationReceipt.mockReturnValueOnce(new Promise(resolve => { complete = resolve; }));
  const old = provider.request(status);
  provider.confirmSubmissionDropped(op);
  await expect(provider.request(batch)).rejects.toThrow('lost');
  complete(receipt);
  await old;
  expect(provider.pendingSubmissionHash).toBe(op);
  await expect(provider.request(batch)).rejects.toThrow('unresolved');
  provider.confirmSubmissionDropped(op);
  await expect(provider.request(batch)).resolves.toEqual({ id: op });
  expect(sign.mock.calls.map(([arg]: any[]) => [arg.userOp.nonce, arg.zkNonce]))
    .toEqual([[7n, 11n], [7n, 11n], [7n, 11n]]);
});

it.each([
  [Response.json({error:{code:-32500,message:'private body'}}), 'RPC -32500'],
  [new Response('private body', {status:429}), 'HTTP 429'],
] as const)('reports only a safe provider code and keeps submission uncertain: %s', async (response, hint) => {
  const client = new ZkAceBundlerClient({ url: 'https://offline.invalid', chainId: 1n });
  const unsigned = buildUnsignedUserOp({ sender: address, callData: '0x', nonce: 0n, maxFeePerGas: 3n, maxPriorityFeePerGas: 1n });
  vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(response));
  const submitted = client.submitUserOp(unsigned);
  await expect(submitted).rejects.toBeInstanceOf(SubmissionUncertain);
  await expect(submitted).rejects.toThrow(hint);
  await expect(submitted).rejects.not.toThrow('private body');
});

it('distinguishes definite invalid parameters from a duplicate or missing acknowledgement', async () => {
  const client = new ZkAceBundlerClient({ url: 'https://offline.invalid', chainId: 1n });
  const unsigned = buildUnsignedUserOp({ sender: address, callData: '0x', nonce: 0n, maxFeePerGas: 3n, maxPriorityFeePerGas: 1n });
  const send = vi.fn()
    .mockResolvedValueOnce(Response.json({error:{code:-32602,message:'invalid params'}}))
    .mockResolvedValueOnce(Response.json({error:{code:-32000,message:'already known'}}))
    .mockResolvedValueOnce(Response.json({result:'0x1234'}));
  vi.stubGlobal('fetch', send);
  await expect(client.submitUserOp(unsigned)).rejects.toThrow('invalid params');
  await expect(client.submitUserOp(unsigned)).rejects.toBeInstanceOf(SubmissionUncertain);
  await expect(client.submitUserOp(unsigned)).rejects.toBeInstanceOf(SubmissionUncertain);
});

it('matches every canonical cross-language vector in docs/zkace-v2-vectors.json', async () => {
  const { readFileSync } = await import('node:fs');
  const { hashTypedData } = await import('viem');
  const {
    computePqUserOpMessage, computePqEip1271Message, buildHybridEip1271TypedData,
    sortAndValidateSigners, computeMultisigUserOpMessage, computeMultisigEip1271Message,
    computeSafePopMessage, computeSafeApprovalMessage,
  } = await import('../src/index.js');
  const v = JSON.parse(readFileSync(new URL('../../docs/zkace-v2-vectors.json', import.meta.url), 'utf8'));
  const ep = v.entryPointV07UserOpHash;
  const opV = buildUnsignedUserOp({
    sender: ep.sender, callData: ep.callData, nonce: BigInt(ep.nonce),
    callGasLimit: BigInt(ep.callGasLimit), verificationGasLimit: BigInt(ep.verificationGasLimit),
    preVerificationGas: BigInt(ep.preVerificationGas),
    maxFeePerGas: BigInt(ep.maxFeePerGas), maxPriorityFeePerGas: BigInt(ep.maxPriorityFeePerGas),
  });
  expect(computeUserOpHashV07(opV, BigInt(ep.chainId), ep.entryPoint)).toBe(ep.expectedUserOpHash);
  const acc = v.accountV2Domains;
  expect(computePqUserOpMessage(acc.account, acc.guardian, BigInt(acc.largeCounter), acc.userOpHash)).toBe(acc.expectedPqUserOpMessage);
  expect(computePqEip1271Message(acc.guardian, BigInt(acc.largeCounter), acc.eip1271Hash)).toBe(acc.expectedPqEip1271Message);
  expect(hashTypedData(buildHybridUserOpTypedData({
    chainId: BigInt(acc.chainId), account: acc.account, userOpHash: acc.userOpHash,
    zkNonce: BigInt(acc.largeCounter), authEpoch: BigInt(acc.hybridUserOpAuthEpoch),
  }))).toBe(acc.expectedHybridUserOpDigest);
  expect(hashTypedData(buildHybridEip1271TypedData({
    chainId: BigInt(acc.chainId), account: acc.account, hash: acc.eip1271Hash, authEpoch: BigInt(acc.largeCounter),
  }))).toBe(acc.expectedHybridEip1271Digest);
  const ms = v.pqMultisigV1;
  const sorted = sortAndValidateSigners(ms.unsortedSigners);
  expect(sorted).toEqual(ms.sortedSigners);
  const msCom = computeMultisigCommitment(ms.threshold, sorted);
  expect(msCom).toBe(ms.expectedCommitment);
  expect(computeMultisigUserOpMessage(msCom, acc.expectedPqUserOpMessage)).toBe(ms.expectedOpSubMessage);
  expect(computeMultisigEip1271Message(msCom, acc.expectedPqEip1271Message)).toBe(ms.expectedEip1271SubMessage);
  const sg = v.safeGuardV1;
  expect(computeSafePopMessage({
    chainId: BigInt(sg.chainId), guard: sg.guardAddress, safe: sg.safe,
    nextEpoch: BigInt(sg.epoch), validator: sg.validator, idCom: sg.idCom,
  })).toBe(sg.expectedPopMessage);
  expect(computeSafeApprovalMessage({
    chainId: BigInt(sg.chainId), guard: sg.guardAddress, safe: sg.safe,
    pqEpoch: BigInt(sg.epoch), safeTxHash: sg.safeTxHash,
  })).toBe(sg.expectedApprovalMessage);
});
