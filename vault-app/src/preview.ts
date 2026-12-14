import commitment from '../../contracts/test/fixtures/sphincs/commitment.hex?raw';
import signature from '../../contracts/test/fixtures/sphincs/sig_nonce0.hex?raw';
import type { Hex } from 'viem';
import { confirmOperation, PendingOperation, RevertedOperation, type OpReceipt } from './operations';
import { createCheckingReadiness, type ChainReadinessReport } from './readiness';

const userOpHash = ('0x' + 'aa'.repeat(32)) as Hex;
const transactionHash = ('0x' + 'bb'.repeat(32)) as Hex;

export async function verifyExample(verify: (data: Record<string, string>) => Promise<{ valid: boolean }>) {
  const example = { chainId: '42161', userOpHash, commitment: commitment.trim(), signature: signature.trim() };
  const original = await verify({ ...example, zkNonce: '0' });
  const changed = await verify({ ...example, zkNonce: '1' });
  if (original.valid !== true || changed.valid !== false) throw new Error('Unexpected public vector result');
  return 'Public C7 signature verified at counter 0. The same signature failed at counter 1 as expected. This checks the local verifier only.';
}

export async function receiptExample(scenario: string) {
  const record: OpReceipt = {
    userOpHash, success: scenario !== 'revert',
    receipt: { transactionHash, status: scenario === 'bundle' ? '0x0' : '0x01' },
  };
  if (!['pending','bundle','revert','confirmed'].includes(scenario)) throw new Error('Choose a receipt example');
  try {
    await confirmOperation(userOpHash, async () => scenario === 'pending' ? null : record, 1);
    return 'Example confirmed. Both inclusion and the individual operation succeeded.';
  } catch (error) {
    if (error instanceof RevertedOperation) return 'Example failed. The bundle succeeded but the operation reverted. Refresh state and check gas before retrying.';
    if (error instanceof PendingOperation) return (scenario === 'bundle' ? 'Example bundle reverted. ' : 'No receipt yet. ') +
      'Outcome unresolved. Keep the UserOp hash. Check again before retrying.';
    throw error;
  }
}

export function offlinePreview(chain: number): ChainReadinessReport {
  return { ...createCheckingReadiness(chain), status: 'preview-only',
    reasons: ['No RPC check yet. Run a local example or open network settings.'] };
}

// Recheck the entire stack on one endpoint. A response on the wrong chain,
// missing bytecode or a mismatch is evidence, so never shop for a better result.
export async function checkReadEndpoints(urls: string[], read: (url: string) => Promise<ChainReadinessReport>,
  current: () => boolean) {
  for (const [index, url] of urls.entries()) {
    if (!current()) return;
    const report = await read(url);
    if (!current()) return;
    if (report.rpcError === null || index === urls.length - 1) return { report, url, index };
  }
}

const SAFE_SUBMISSION_CODE = /^(?:http:[1-5]\d\d|rpc:-325\d\d|ambiguous)$/;

export function diagnostics(report: ChainReadinessReport, options: {
  settingsBlocked?: boolean; custom: boolean; fallback: boolean; customBundler: boolean; paymaster: boolean; pending: boolean;
  accountError: boolean; simulation: boolean; release: boolean; lastSubmissionCode?: string;
}) {
  // Positive list of non-identifying fields. Never copy RPC messages or vault state.
  const state = options.settingsBlocked ? 'settings-blocked' : report.status === 'checking' ? 'checking' : report.rpcError !== null ? 'rpc-error'
    : report.chainIdObserved === null ? 'unchecked' : !report.chainIdMatched ? 'wrong-chain' : report.status;
  const checks = ['entryPoint','senderCreator','create2Deployer','factoryV2','sphincsC7Validator','starkVerifierV2','pqMultisigValidator'] as const;
  return {
    schema: 'zkace-support/1', chainId: report.chainIdExpected, state,
    policy: options.release ? 'release' : 'preview',
    rpc: options.settingsBlocked ? 'off' : options.custom ? 'custom' : options.fallback ? 'fallback' : 'default',
    bundler: options.settingsBlocked ? 'off' : options.customBundler ? 'custom' : 'default',
    paymasterConfigured: options.paymaster, localSimulation: options.simulation,
    pending: options.pending, accountError: options.accountError,
    ...(options.lastSubmissionCode && SAFE_SUBMISSION_CODE.test(options.lastSubmissionCode)
      ? { lastSubmissionCode: options.lastSubmissionCode } : {}),
    ...(report.chainIdMatched && !report.rpcError && report.status !== 'checking' ? {
      runtimeMatched: Object.fromEntries(checks.map(name => [name, report[name].bytecodeMatched])),
      immutablesMatched: report.factoryImmutablesVerified,
    } : {}),
  };
}
