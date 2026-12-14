import { decodeEventLog, parseAbiItem } from 'viem';
import { ENTRY_POINT_V07 } from './contracts-v2.mjs';

export const operationEvent = parseAbiItem(
  'event UserOperationEvent(bytes32 indexed userOpHash, address indexed sender, address indexed paymaster, uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed)',
);

// Local fixture adapter. A mined bundle can contain both failed and successful calls.
export function operationReceipt(tx, hash, sender, nonce) {
  if (tx.status !== 'success') return null;
  const matches = [];
  for (const log of tx.logs) {
    if (log.address.toLowerCase() !== ENTRY_POINT_V07.toLowerCase()) continue;
    try {
      const { args } = decodeEventLog({ ...log, abi: [operationEvent], strict: true });
      if (args.userOpHash.toLowerCase() === hash.toLowerCase() &&
          args.sender.toLowerCase() === sender.toLowerCase()) matches.push(args);
    } catch {
      // Other EntryPoint events do not prove the outcome.
    }
  }
  if (matches.length !== 1 || (nonce !== undefined && matches[0].nonce !== nonce)) return null;
  // Deliberately use a padded status to exercise clients' numeric parsing.
  return { userOpHash: hash, entryPoint: ENTRY_POINT_V07, sender, success: matches[0].success,
    receipt: { transactionHash: tx.transactionHash, status: '0x01' } };
}
