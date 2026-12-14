import { expect, it, vi } from 'vitest';
import { checkReadEndpoints, diagnostics, offlinePreview, verifyExample } from '../src/preview';
import { validateEndpointUrl, parseBatchCallsJson } from '../src/chains';
import { builderForReport, exampleSafe } from '../../website/public/scanner.js';

it('uses a single complete report and stops on wrong network, conflicting evidence or cancellation', async () => {
  const error = { ...offlinePreview(1), rpcError: 'unavailable' };
  const mismatch = { ...offlinePreview(1), chainIdObserved: 10 };
  const read = vi.fn().mockResolvedValueOnce(error).mockResolvedValueOnce(mismatch);
  expect(await checkReadEndpoints(['a','b','c'], read, () => true)).toEqual({ index: 1, url: 'b', report: mismatch });
  expect(read.mock.calls).toEqual([['a'],['b']]);
  const custom = vi.fn().mockResolvedValue(error);
  expect(await checkReadEndpoints(['custom'], custom, () => true)).toMatchObject({ index: 0, report: error });
  expect(custom).toHaveBeenCalledTimes(1);
  let enabled = true;
  const cancel = vi.fn(async () => { enabled = false; return error; });
  expect(await checkReadEndpoints(['a','b'], cancel, () => enabled)).toBeUndefined();
  expect(cancel).toHaveBeenCalledTimes(1);
});

it('does not expose raw failure details in a shareable support record', () => {
  const report = { ...offlinePreview(1), reasons: ['https://example.invalid/'], rpcError: 'private details' };
  const base = { custom: true, fallback: false, customBundler: true, paymaster: true,
    pending: true, accountError: true, simulation: false, release: false };
  const record = diagnostics(report, { ...base, lastSubmissionCode: 'https://secret.invalid/private' });
  expect(record.state).toBe('rpc-error');
  expect('lastSubmissionCode' in record).toBe(false);
  expect(JSON.stringify(record)).not.toMatch(/private|https|0x/);
  expect(diagnostics(report, { ...base, lastSubmissionCode: 'rpc:-32500' }).lastSubmissionCode).toBe('rpc:-32500');
  expect(diagnostics(report, { ...base, lastSubmissionCode: 'http:429' }).lastSubmissionCode).toBe('http:429');
  expect(diagnostics(report, { ...base, lastSubmissionCode: 'ambiguous' }).lastSubmissionCode).toBe('ambiguous');
  expect(() => validateEndpointUrl('https://example.invalid/path#fragment')).toThrow();
});

it('detects a verifier that accepts the altered vector and supports retry', async () => {
  await expect(verifyExample(async () => ({valid:true}))).rejects.toThrow();
  await expect(verifyExample(async data => ({ valid: data.zkNonce === '0' }))).resolves.toContain('Public C7');
});

it('does not conflate review exports or Safe self-calls with transferable vault batches', () => {
  const preview = builderForReport(exampleSafe());
  expect(() => parseBatchCallsJson(JSON.stringify(preview))).toThrow(/review preview/);
  delete preview.meta.description;
  expect(() => parseBatchCallsJson(JSON.stringify(preview))).toThrow(/original Safe/);
});
