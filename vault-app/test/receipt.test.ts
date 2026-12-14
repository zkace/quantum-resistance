import { it, expect, vi } from 'vitest';
import { encodeEventTopics, encodeAbiParameters, zeroAddress, type Hex } from 'viem';
import { operationEvent, operationReceipt } from '../scripts/operation-receipt.mjs';
import { confirmOperation, RevertedOperation } from '../src/operations';
import { ENTRY_POINT_V07 } from '../src/chains';

const sender = '0x1111111111111111111111111111111111111111';
const hash = ('0x' + 'aa'.repeat(32)) as Hex;
const other = ('0x' + 'bb'.repeat(32)) as Hex;
const context = { entryPoint: ENTRY_POINT_V07, sender } as const;
function event(userOpHash: Hex, success: boolean) {
  return {
    address: ENTRY_POINT_V07,
    topics: encodeEventTopics({ abi: [operationEvent], args: { userOpHash, sender, paymaster: zeroAddress } }),
    data: encodeAbiParameters([{ type: 'uint256' }, { type: 'bool' }, { type: 'uint256' }, { type: 'uint256' }], [5n, success, 3n, 2n]),
  };
}
const tx = { transactionHash: other, status: 'success', logs: [event(hash, false), event(other, true)] };

it('resolves each operation independently, including failure in a successful bundle', async () => {
  const failed = operationReceipt(tx, hash, sender);
  expect(failed).toMatchObject({ success: false, receipt: { status: '0x01' } });
  await expect(confirmOperation(hash, async () => failed, 1, undefined, undefined, context)).rejects.toBeInstanceOf(RevertedOperation);
  expect(operationReceipt(tx, other, sender)?.success).toBe(true);
});

it('requires a unique matching event in a successful transaction from the intended EntryPoint', () => {
  for (const change of [{ status: 'reverted' }, { logs: [] }, { logs: [tx.logs[1]] },
    { logs: [tx.logs[0], tx.logs[0]] }, { logs: [{ ...tx.logs[0], address: zeroAddress }] }]) {
    expect(operationReceipt({ ...tx, ...change }, hash, sender)).toBeNull();
  }
  expect(operationReceipt(tx, hash, zeroAddress)).toBeNull();
  expect(operationReceipt(tx, other, sender, 4n)).toBeNull();
  expect(operationReceipt(tx, other, sender, 5n)?.success).toBe(true);
});

it('retains ambiguous outcomes across reads and can recover on consistent inclusion', async () => {
  const good = operationReceipt(tx, other, sender);
  const read = vi.fn().mockResolvedValueOnce({ ...good, sender: zeroAddress })
    .mockResolvedValueOnce({ ...good, entryPoint: zeroAddress }).mockResolvedValueOnce(good);
  await expect(confirmOperation(other, read, 2, async () => {}, undefined, context)).rejects.toThrow('conflicting');
  await expect(confirmOperation(other, read, 1, undefined, undefined, context)).resolves.toMatchObject({ userOpHash: other });
});
