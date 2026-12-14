import { expect, it, vi } from 'vitest';
import { type Hex } from 'viem';
import { CHAINS, parseExactUnits, parseBatchCallsJson, buildMultisigConfig } from '../src/chains';
import {
  estimatedGas, checkAccountCode, checkIdentity, confirmOperation, isSuccessReceiptStatus, normalizeGuardianSignature,
  PendingOperation, rotationCommitment, parsePaymasterResponse, SessionChangedError, sponsorshipFields,
} from '../src/operations';

const op = ('0x' + '11'.repeat(32)) as Hex;
const tx = ('0x' + '22'.repeat(32)) as Hex;
const to = '0x1111111111111111111111111111111111111111';
const skip = async () => {};
it('requires an affirmative, matching operation receipt with a transaction hash', async () => {
  const good = { userOpHash: op, success: true, receipt: { transactionHash: tx } };
  for (const value of [null, {}, { success: true }, { ...good, userOpHash: tx },
    { ...good, userOpHash: undefined }, { ...good, receipt: { transactionHash: tx, status: '0x0' } }]) {
    await expect(confirmOperation(op, async () => value, 2, skip)).rejects.toBeInstanceOf(PendingOperation);
  }
  const broken = vi.fn().mockRejectedValue(new Error('offline'));
  await expect(confirmOperation(op, broken, 30, skip)).rejects.toThrow('pending');
  expect(broken).toHaveBeenCalledTimes(3);
  await expect(confirmOperation(op, async () => ({ ...good, success: false }), 2, skip)).rejects.toThrow('reverted');
  const later = vi.fn().mockResolvedValueOnce(null).mockResolvedValueOnce(good);
  await expect(confirmOperation(op, later, 2, skip)).resolves.toEqual({ userOpHash: op, txHash: tx });

  // Session lock / chain change MUST abort receipt polling immediately without swallowing or retrying.
  const locked = vi.fn().mockRejectedValue(new SessionChangedError());
  const pauseSpy = vi.fn(skip);
  await expect(confirmOperation(op, locked, 30, pauseSpy)).rejects.toBeInstanceOf(SessionChangedError);
  expect(locked).toHaveBeenCalledTimes(1);
  expect(pauseSpy).not.toHaveBeenCalled();
});

it('checks the current identity and never deploys an imported address on another chain', () => {
  const current = { scheme: 'sphincs-c7' as const, watchOnly: true, sphincsCom: op, starkCom: null, idCom: op };
  expect(() => checkIdentity(current)).not.toThrow();
  expect(() => checkIdentity({ ...current, idCom: tx })).toThrow('identity');
  expect(() => checkAccountCode(undefined, true)).toThrow('No deployed vault');
  expect(checkAccountCode(undefined, false)).toBe(false);
  expect(() => checkAccountCode('0x1234', true)).toThrow('bytecode');
  const ms = buildMultisigConfig(2, [tx, op]);
  const idCom = rotationCommitment('pq-multisig', tx + '\n' + op, 2);
  expect(idCom).toBe(ms.multisigIdCom);
  expect(() => checkIdentity({ ...current, idCom, scheme: 'pq-multisig', multisig: ms })).not.toThrow();
  expect(() => rotationCommitment('pq-multisig', op + ',' + op, 2)).toThrow('Duplicate');
  expect(rotationCommitment('sphincs-c7', tx, 1)).toBe(tx);
});

it('preserves exact amounts, checks Safe network and rejects unsupported method-only calls', () => {
  expect(parseExactUnits('1.000001', 6)).toBe(1000001n);
  expect(() => parseExactUnits('1.0000009', 6)).toThrow();
  expect(() => parseExactUnits('1.0000000000000000001', 18)).toThrow();
  const safe = (value: string) => '{"chainId":"1","transactions":[{"to":"' + to + '","value":' + value + '}]}';
  expect(parseBatchCallsJson(safe('"1000000000000000001"'), undefined, 1)[0].value).toBe(1000000000000000001n);
  expect(() => parseBatchCallsJson(safe('1000000000000000001'))).toThrow('quoted');
  expect(() => parseBatchCallsJson(safe('0'), undefined, 10)).toThrow('chainId');
  expect(() => parseBatchCallsJson(JSON.stringify([{ to, data: null, contractMethod: { name: 'transfer' } }]))).toThrow('calldata');
});

it('preserves stub limits and fails on a missing final sponsorship', () => {
  const stub = parsePaymasterResponse({ paymaster: to, paymasterData: '0x12', paymasterVerificationGasLimit: '0x555', paymasterPostOpGasLimit: '0x777' }, false);
  expect(sponsorshipFields(stub)).toEqual({ paymaster: to, paymasterData: '0x12', paymasterVerificationGasLimit: '0x555', paymasterPostOpGasLimit: '0x777' });
  const final = parsePaymasterResponse({ paymasterData: '0x1234' }, true, stub);
  expect(final).toEqual({ ...stub, isFinal: true, paymasterData: '0x1234' });
  for (const payload of [null, {}, { paymaster: to }, { paymasterData: '0x3' }]) {
    expect(() => parsePaymasterResponse(payload, true, stub)).toThrow('Sponsorship');
  }
});

it('parses numeric receipt status variants while failing closed on outer reverts or malformed status', async () => {
  const good = { userOpHash: op, success: true, receipt: { transactionHash: tx } };
  for (const status of [undefined, '0x1', '0x01', '0x0001', '1', 1]) {
    expect(isSuccessReceiptStatus(status)).toBe(true);
    await expect(confirmOperation(op, async () => ({ ...good, receipt: { transactionHash: tx, status } }), 1, skip))
      .resolves.toEqual({ userOpHash: op, txHash: tx });
  }
  for (const status of [null, '0x0', '0x00', '0', 0, '0x2', 2, '', 'invalid', NaN, true, {}]) {
    expect(isSuccessReceiptStatus(status)).toBe(false);
    await expect(confirmOperation(op, async () => ({ ...good, receipt: { transactionHash: tx, status: status as any } }), 1, skip))
      .rejects.toBeInstanceOf(PendingOperation);
  }
});

it('enforces EIP-2 low-s canonicality and v normalization on guardian ECDSA signatures', () => {
  const rOk = '11'.repeat(32);
  const sMaxLow = '7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0';
  const sMinHigh = '7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1';
  const zero32 = '00'.repeat(32);
  const secpN = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';

  expect(normalizeGuardianSignature(`0x${rOk}${sMaxLow}00` as Hex)).toBe(`0x${rOk}${sMaxLow}1b`);
  expect(normalizeGuardianSignature(`0x${rOk}${sMaxLow}01` as Hex)).toBe(`0x${rOk}${sMaxLow}1c`);
  expect(normalizeGuardianSignature(`0x${rOk}${sMaxLow}1b` as Hex)).toBe(`0x${rOk}${sMaxLow}1b`);
  expect(normalizeGuardianSignature(`0x${rOk}${sMaxLow}1c` as Hex)).toBe(`0x${rOk}${sMaxLow}1c`);

  expect(() => normalizeGuardianSignature(`0x${rOk}${sMinHigh}1b` as Hex)).toThrow(/high-s|EIP-2/i);
  expect(() => normalizeGuardianSignature(`0x${rOk}${zero32}1b` as Hex)).toThrow(/invalid or high-s/i);
  expect(() => normalizeGuardianSignature(`0x${zero32}${sMaxLow}1b` as Hex)).toThrow(/r value/i);
  expect(() => normalizeGuardianSignature(`0x${secpN}${sMaxLow}1b` as Hex)).toThrow(/r value/i);
  expect(() => normalizeGuardianSignature(`0x${rOk}${sMaxLow}1a` as Hex)).toThrow(/recovery byte/i);
});

it('configures HTTPS default and fallback RPC endpoints for all four supported networks', () => {
  for (const cfg of Object.values(CHAINS)) {
    expect(cfg.defaultRpc).toMatch(/^https:\/\//);
    expect(cfg.defaultBundlerRpc).toMatch(/^https:\/\//);
    expect(cfg.fallbackRpcs.length).toBeGreaterThanOrEqual(2);
    for (const u of cfg.fallbackRpcs) {
      expect(u).toMatch(/^https:\/\//);
      expect(u).not.toBe(cfg.defaultRpc);
    }
  }
});

it('uses exact gas estimates and ends a failed bundle poll immediately without resolving the operation', async () => {
  for (const value of [null, '0x0', '0x', Number.MAX_SAFE_INTEGER + 1, String(1n << 128n), true]) {
    expect(() => estimatedGas(value, 120n)).toThrow();
  }
  expect(estimatedGas('0x64', 120n)).toBe(120n);
  const read = vi.fn(async () => ({ userOpHash: op, success: false, receipt: { transactionHash: tx, status: 0 } }));
  await expect(confirmOperation(op, read, 3, skip)).rejects.toThrow('unconfirmed');
  expect(read).toHaveBeenCalledTimes(1);
});
