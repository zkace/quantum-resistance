import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, expect, it, vi } from 'vitest';
import { hashMessage } from 'viem';
import { ENTRY_POINT_V07, V2_CONTRACTS, ZERO_ADDRESS, ZERO_BYTES32 } from '../src/chains';
import { createCheckingReadiness } from '../src/readiness';

// Minimal DOM for the real main.ts listeners. Nodes are keyed by actual markup,
// and missing IDs fail the test. No browser, network, crypto or real timers.
class Element {
  classes = new Set<string>();
  classList = {
    contains: (name: string) => this.classes.has(name),
    add: (name: string) => this.classes.add(name),
    remove: (...names: string[]) => names.forEach(name => this.classes.delete(name)),
    toggle: (name: string, enabled: boolean) => enabled ? this.classes.add(name) : this.classes.delete(name),
  };
  handlers: Record<string, Function> = {};
  style: Record<string, string> = {};
  dataset: Record<string, string> = {};
  options = [];
  value = '';
  children: any[] = [];
  open = false;
  hidden = false;
  checked = false;
  disabled = false;
  get textContent() { return this.children.map(child => typeof child === 'string' ? child : child.textContent).join(''); }
  set textContent(value: string) { this.children = [value]; }
  constructor(public id = '') {}
  append(...items: any[]) { this.children.push(...items); }
  appendChild(item: any) { this.append(item); }
  replaceChildren(...items: any[]) { this.children = items; }
  addEventListener(event: string, callback: Function) { this.handlers[event] = callback; }
  fire(event = 'click') { return this.handlers[event]({ currentTarget: this }); }
  focus() {}
  select() {}
  showModal() { this.open = true; }
  close() { this.open = false; }
}

const original = '0x1111111111111111111111111111111111111111';
const current = '0x' + '12'.repeat(32);
const signed = '0x' + '34'.repeat(3704);
const op = '0x' + '56'.repeat(32);
const tx = '0x' + '78'.repeat(32);

function deployedCode() {
  const out = resolve('..', process.env.FOUNDRY_OUT || 'contracts/out');
  const { deployedBytecode: art } = JSON.parse(readFileSync(resolve(out, 'ZkAceAccountV2.sol/ZkAceAccountV2.json'), 'utf8'));
  const bytes = Buffer.from(art.object.slice(2), 'hex');
  for (const { start } of Object.values(art.immutableReferences).flat() as { start: number }[]) {
    Buffer.from(ENTRY_POINT_V07.slice(2).padStart(64, '0'), 'hex').copy(bytes, start);
  }
  return '0x' + bytes.toString('hex');
}

async function boot(options: {
  onboarding?: boolean; localRpc?: boolean; pending?: boolean; phraseStub?: boolean; guardian?: string;
  wrongIdentity?: boolean; noStorage?: boolean; nodeVersion?: string; malformedEndpoints?: boolean; invalidUrl?: boolean; storageDenied?: boolean;
} = {}) {
  const { localRpc = true } = options;
  const html = readFileSync('index.html', 'utf8');
  const nodes = Object.fromEntries([...html.matchAll(/\bid="([^"]+)"/g)].map(([, id]) => [id, new Element(id)]));
  const el = (id: string) => {
    if (!nodes[id]) throw new Error('Unknown control ' + id);
    return nodes[id];
  };
  const dom = {
    getElementById: el, createElement: () => new Element(), createTextNode: (msg: string) => msg,
    querySelectorAll: (sel: string) => sel === '.screen' ? Object.values(nodes).filter(n => n.id.startsWith('screen-')) : [],
    querySelector: () => null,
  };
  const storage = new Map<string, string>();
  const sessStorage = new Map<string, string>();
  if (options.pending) sessStorage.set('zkace:v2:pending:arbitrum:' + original, op);
  if (localRpc) {
    storage.set(
      'zkace:v2:endpoints',
      JSON.stringify({
        arbitrum: { rpc: 'http://127.0.0.1:8545', bundler: 'http://localhost:4337' },
        base: { rpc: 'http://127.0.0.1:8545', bundler: 'http://localhost:4337' },
        ethereum: { rpc: 'http://127.0.0.1:8545', bundler: 'http://localhost:4337' },
      }),
    );
  }
  if (options.invalidUrl) {
    storage.set('zkace:v2:endpoints', JSON.stringify({ arbitrum: { rpc: 'http://old.invalid' } }));
  }
  if (options.malformedEndpoints) {
    storage.set('zkace:v2:endpoints', JSON.stringify({ arbitrum: {
      rpc: { url: 'removed' }, bundler: 'http://localhost:4337', paymaster: false,
    } }));
  }
  const denied = () => { throw new Error('Storage access denied'); };
  vi.stubGlobal('localStorage', options.storageDenied ? { getItem: denied, setItem: denied } : {
    getItem: (k: string) => storage.get(k) ?? null, setItem: (k: string, v: string) => storage.set(k, v),
  });
  vi.stubGlobal('sessionStorage', {
    getItem: (k: string) => sessStorage.get(k) ?? null,
    setItem: (k: string, v: string) => {
      if (options.noStorage) throw new Error('storage denied');
      sessStorage.set(k, v);
    },
    removeItem: (k: string) => sessStorage.delete(k),
  });
  vi.stubGlobal('document', dom);
  vi.stubGlobal('window', { confirm: vi.fn(() => true), addEventListener: vi.fn(), setTimeout: vi.fn(), setInterval: vi.fn(), clearTimeout: vi.fn(), clearInterval: vi.fn() });
  const terminate = vi.fn();
  vi.stubGlobal('Worker', class {
    terminate = terminate;
    onmessage!: Function;
    postMessage({ id, payload }: { id: number; payload?: { zkNonce?: string } }) { this.onmessage({ data: { id, ok: true, result: { valid: payload?.zkNonce !== '1', sphincsCom: current, starkCom: null } } }); }
  });
  const rpc = vi.fn(async (method: string, params: any[]) => {
    if (method === 'getUserOpHash') return op;
    if (method === 'eth_sendUserOperation') return op;
    if (method === 'eth_getUserOperationReceipt') return { userOpHash: op, success: true, receipt: { transactionHash: tx } };
    if (method === 'eth_estimateUserOperationGas') return { callGasLimit: '0x123', verificationGasLimit: '0x567', preVerificationGas: '0x456' };
    if (method === 'pm_getPaymasterStubData') return { paymaster: original, paymasterData: '0xab', paymasterPostOpGasLimit: '0x456' };
    if (method === 'pm_getPaymasterData') return { paymasterData: '0xabcd' };
    throw new Error('Unexpected request ' + method);
  });
  vi.stubGlobal('fetch', vi.fn(async (_: string, init: any) => {
    if (!init?.body) return Response.json({});
    const { method, params } = JSON.parse(init.body);
    return Response.json({ result: await rpc(method, params) });
  }));
  const state: Record<string, any> = {
    validator: V2_CONTRACTS.sphincsC7Validator, idCom: options.wrongIdentity ? ZERO_BYTES32 : current, guardian: options.guardian ?? ZERO_ADDRESS, authEpoch: 2n,
    zkNonce: 9007199254740993n, paused: false, pendingIdCom: ZERO_BYTES32, pendingValidator: ZERO_ADDRESS,
    pendingGuardian: ZERO_ADDRESS, guardianUpdatePending: false, pendingValidatorIdCom: ZERO_BYTES32,
    isValidSignature: '0x1626ba7e',
  };
  const code = deployedCode();
  const getBalance = vi.fn(async () => 10n ** 18n);
  const client = {
    request: async () => options.nodeVersion ?? 'anvil/v1.0',
    getCode: async () => code, getBalance,
    readContract: async ({ functionName, args }: any) => functionName === 'getUserOpHash'
      ? rpc(functionName, args) : state[functionName] ?? 0n,
    estimateFeesPerGas: async () => ({ maxFeePerGas: 10n, maxPriorityFeePerGas: 1n }),
  };
  const recover = vi.fn(async () => options.guardian);
  vi.doMock('viem', async () => ({
    ...await vi.importActual('viem'), createPublicClient: () => client, recoverTypedDataAddress: recover,
  }));
  if (options.phraseStub) vi.doMock('@scure/bip39', () => ({ validateMnemonic: () => true, generateMnemonic: vi.fn() }));
  vi.doMock('qrcode', () => ({ default: { toCanvas: vi.fn() } }));
  vi.doMock('../src/readiness', async () => ({
    ...await vi.importActual('../src/readiness'),
    verifyChainReadiness: async (_client: unknown, chain: number) => ({
      ...createCheckingReadiness(chain), status: 'verified', schemeVerified: { 'sphincs-c7': true, 'pq-multisig': true },
    }),
  }));
  await import('../src/main');
  if (options.onboarding) return { el, state, rpc, getBalance, sessStorage, recover };
  if (options.phraseStub) {
    el('import-address').value = original;
    el('import-scheme').value = 'sphincs-c7';
    el('import-mnemonic').value = 'stub only';
    await el('btn-confirm-import').fire();
  } else {
    el('watch-mode-select').value = 'sphincs-c7';
    el('watch-idcom-input').value = current;
    el('watch-address').value = original;
    await el('btn-confirm-watch').fire();
    expect(terminate).toHaveBeenCalledTimes(1);
  }
  if (localRpc && !options.nodeVersion && !options.wrongIdentity) expect(el('vault-addr-display').textContent).toBe(original);
  return { el, state, rpc, getBalance, sessStorage, recover };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetModules();
  for (const mod of ['viem', 'qrcode', '../src/readiness', '@scure/bip39']) vi.doUnmock(mod);
});

it('reopens a rotated vault, preserves endpoint edits and ignores a late balance from the previous chain', async () => {
  const { el, state, getBalance } = await boot();
  el('custom-rpc-input').value = 'https://draft.invalid';
  await el('btn-send').fire();
  expect(el('send-policy-error').textContent).toBe('');
  expect(el('custom-rpc-input').value).toContain('draft');
  const slow = Promise.withResolvers<bigint>();
  getBalance.mockImplementationOnce(() => slow.promise).mockResolvedValueOnce(2n * 10n ** 18n);
  el('chain-select').value = 'base';
  const first = el('chain-select').fire('change');
  await vi.waitFor(() => expect(getBalance).toHaveBeenCalledTimes(2));
  el('chain-select').value = 'ethereum';
  await el('chain-select').fire('change');
  slow.resolve(3n * 10n ** 18n);
  await first;
  expect(el('balance-eth').textContent).toBe('2.0000 ETH');
  state.idCom = ZERO_BYTES32;
  el('chain-select').value = 'base';
  await el('chain-select').fire('change');
  expect(el('btn-send').disabled).toBe(true);
  expect(el('vault-addr-display').textContent).not.toContain(original);
});

it('sends an exact watch-only transfer through both sponsorship phases and clears it only after receipt', async () => {
  const { el, rpc } = await boot();
  el('custom-paymaster-input').value = 'http://localhost:7677';
  await el('btn-save-rpc').fire();
  el('btn-send').fire();
  el('send-amount').value = '0.1';
  el('send-to').value = '0x2222222222222222222222222222222222222222';
  el('btn-authorize').fire();
  await vi.waitFor(() => expect(el('modal-airgap').open).toBe(true));
  expect(JSON.parse(el('airgap-req-out').value).zkNonce).toBe('9007199254740993');
  expect(el('send-amount').value).toBe('0.1');
  el('airgap-sig-input').value = signed;
  await el('btn-airgap-submit').fire();
  await vi.waitFor(() => expect(el('send-amount').value).toBe(''));
  const sent = (name: string) => rpc.mock.calls.find(([method]) => method === name)?.[1][0];
  expect(sent('pm_getPaymasterData')).toMatchObject({ paymasterData: '0xab', paymasterPostOpGasLimit: '0x456' });
  expect(sent('eth_sendUserOperation')).toMatchObject({ paymasterData: '0xabcd', paymasterPostOpGasLimit: '0x456' });
  expect(sent('eth_sendUserOperation').factory).toBeUndefined();
  expect(el('global-toast').textContent).toContain('Sent 0.1 ETH');
});

it('hashes the exact EIP-191 message, clears obsolete output and avoids a worker derivation for offline rotation', async () => {
  const { el } = await boot();
  el('btn-rotate').fire();
  expect(el('rotate-backup').textContent).toContain(original);
  expect(el('rotate-online').hidden).toBe(true);
  expect(el('rotate-offline').hidden).toBe(false);
  el('btn-rotate-cancel-modal').fire();
  el('btn-sign-eip1271').fire();
  el('eip1271-input').value = ' hello ';
  el('btn-eip1271-submit').fire();
  await vi.waitFor(() => expect(el('modal-airgap').open).toBe(true));
  expect(JSON.parse(el('airgap-req-out').value).digest).toBe(hashMessage(' hello '));
  el('airgap-sig-input').value = signed;
  await el('btn-airgap-submit').fire();
  await vi.waitFor(() => expect(el('eip1271-sig-out').value).toBe(signed));
  el('eip1271-input').value = '';
  el('eip1271-input').fire('input');
  el('btn-eip1271-submit').fire();
  expect(el('eip1271-sig-out').value).toBe('');
  expect(el('eip1271-result-wrap').style.display).toBe('none');
});

it('offers a receipt recheck after a lost acknowledgement without resubmitting or clearing the form', async () => {
  const { el, rpc } = await boot();
  const normal = rpc.getMockImplementation()!;
  rpc.mockImplementation(async (method, params) => {
    if (method === 'eth_sendUserOperation') throw new Error('connection lost');
    return normal(method, params);
  });
  el('btn-send').fire();
  el('send-amount').value = '0.1';
  el('send-to').value = '0x2222222222222222222222222222222222222222';
  el('btn-authorize').fire();
  await vi.waitFor(() => expect(el('modal-airgap').open).toBe(true));
  el('airgap-sig-input').value = signed;
  await el('btn-airgap-submit').fire();
  const box = el('pending-operation');
  await vi.waitFor(() => expect(box.textContent).toContain(op));
  expect(el('send-amount').value).toBe('0.1');
  await box.children.at(-1).fire();
  expect(box.textContent).toBe('');
  expect(el('global-toast').textContent).toContain('confirmed');
  expect(rpc.mock.calls.filter(([method]) => method === 'eth_sendUserOperation')).toHaveLength(1);
});

it('stops before signing if a pending proposal changed without an epoch change', async () => {
  const { el, state, rpc } = await boot();
  state.pendingIdCom = '0x' + 'ab'.repeat(32);
  el('btn-send').fire();
  el('send-amount').value = '0.1';
  el('send-to').value = '0x2222222222222222222222222222222222222222';
  el('btn-authorize').fire();
  await vi.waitFor(() => expect(el('send-inline-error').textContent).toContain('configuration changed'));
  expect(el('modal-airgap').open).toBe(false);
  expect(rpc.mock.calls.some(([method]) => method === 'eth_sendUserOperation')).toBe(false);
});

it('keeps public mainnets fail-closed under the pre-audit gate even if RPC reports matching bytecode', async () => {
  const { el } = await boot({ localRpc: false });
  expect(el('btn-send').disabled).toBe(true);
  expect(el('btn-receive').disabled).toBe(true);
  expect(el('vault-addr-display').textContent).not.toContain(original);
  expect(el('preaudit-bar').textContent).toContain('Pre-audit safety lock');
});

it('refreshes balance and clears sessionStorage after a reverted pending operation recheck and shows guardian backup warning', async () => {
  const { el, rpc, getBalance, sessStorage } = await boot();
  const normal = rpc.getMockImplementation()!;
  rpc.mockImplementation(async (method, params) => {
    if (method === 'eth_sendUserOperation') throw new Error('timeout');
    if (method === 'eth_getUserOperationReceipt') return { userOpHash: op, success: false, receipt: { transactionHash: tx } };
    return normal(method, params);
  });
  el('btn-send').fire();
  el('send-amount').value = '0.1';
  el('send-to').value = '0x2222222222222222222222222222222222222222';
  el('btn-authorize').fire();
  await vi.waitFor(() => expect(el('modal-airgap').open).toBe(true));
  el('airgap-sig-input').value = signed;
  await el('btn-airgap-submit').fire();
  const box = el('pending-operation');
  await vi.waitFor(() => expect(box.textContent).toContain(op));
  expect(sessStorage.size).toBe(1);

  const callsBeforeRecheck = getBalance.mock.calls.length;
  getBalance.mockResolvedValueOnce(9n * 10n ** 17n);
  await box.children.at(-1).fire();
  expect(box.textContent).toBe('');
  expect(sessStorage.size).toBe(0);
  expect(getBalance.mock.calls.length).toBeGreaterThan(callsBeforeRecheck);
  expect(el('global-toast').textContent).toContain('reverted');

  el('btn-guardian').fire();
  expect(el('guardian-backup').textContent).toContain(original);
});


async function authorizeTransfer(el: (id: string) => Element) {
  el('btn-send').fire();
  el('send-amount').value = '0.1';
  el('send-to').value = '0x2222222222222222222222222222222222222222';
  el('btn-authorize').fire();
  await vi.waitFor(() => expect(el('modal-airgap').open).toBe(true));
  el('airgap-sig-input').value = signed;
  await el('btn-airgap-submit').fire();
}

it('records the local hash before the bundler responds, and refreshes even on an immediate revert', async () => {
  const { el, rpc, sessStorage, getBalance } = await boot();
  const normal = rpc.getMockImplementation()!;
  const accepted = Promise.withResolvers<string>();
  rpc.mockImplementation(async (method, params) => {
    if (method === 'eth_sendUserOperation') return accepted.promise;
    if (method === 'eth_getUserOperationReceipt') return { userOpHash: op, success: false, receipt: { transactionHash: tx } };
    return normal(method, params);
  });
  await authorizeTransfer(el);
  await vi.waitFor(() => expect([...sessStorage.values()]).toEqual([op]));
  const reads = getBalance.mock.calls.length;
  accepted.resolve(op);
  await vi.waitFor(() => expect(el('send-inline-error').textContent).toContain('reverted'));
  expect(getBalance.mock.calls.length).toBeGreaterThan(reads);
  expect(sessStorage.size).toBe(0);
  expect(el('pending-operation').textContent).toBe('');
});

it.each([true, false])('restores pending status after import (phrase stub %s), endpoint save and network return', async phraseStub => {
  const { el, rpc, sessStorage } = await boot({ pending: true, phraseStub });
  const box = el('pending-operation');
  expect(box.textContent).toContain(op);
  await el('btn-save-rpc').fire();
  expect(box.textContent).toContain(op);
  el('chain-select').value = 'base';
  await el('chain-select').fire('change');
  expect(box.textContent).toBe('');
  el('chain-select').value = 'arbitrum';
  await el('chain-select').fire('change');
  expect(box.textContent).toContain(op);
  el('btn-send').fire();
  el('send-amount').value = '0.1';
  el('send-to').value = original;
  el('btn-authorize').fire();
  await vi.waitFor(() => expect(el('send-inline-error').textContent).toContain('unresolved'));
  expect(rpc).not.toHaveBeenCalled();
  await box.children.at(-1).fire();
  expect(el('send-inline-error').textContent).toBe('');
  expect(sessStorage.size).toBe(0);
  expect(rpc.mock.calls.map(([method]) => method)).toEqual(['eth_getUserOperationReceipt']);
});

it('keeps a pending lookup when tab storage is denied and only forgets with explicit confirmation', async () => {
  const { el, rpc } = await boot({ noStorage: true });
  const normal = rpc.getMockImplementation()!;
  rpc.mockImplementation(async (method, params) => {
    if (method === 'eth_sendUserOperation') throw new Error('timeout');
    return normal(method, params);
  });
  await authorizeTransfer(el);
  const box = el('pending-operation');
  await vi.waitFor(() => expect(box.textContent).toContain('Storage unavailable'));
  await el('btn-save-rpc').fire();
  expect(box.textContent).toContain(op);
  vi.mocked(window.confirm).mockReturnValueOnce(false);
  box.children.at(-2).fire();
  expect(box.textContent).toContain(op);
  box.children.at(-2).fire();
  expect(box.textContent).toBe('');
});

it('distinguishes identity mismatch from a public release gate and clears stale account status', async () => {
  const { el } = await boot({ localRpc: false, wrongIdentity: true });
  expect(el('chain-deploy-banner').textContent).toContain('Active identity differs');
  expect(el('settings-guardian').textContent).toBe('Unverified');
  expect(el('btn-send').disabled).toBe(true);
  expect(el('btn-receive').disabled).toBe(true);
});

it('does not treat a local proxy or a mixed local/public endpoint set as a local simulation', async () => {
  const { el } = await boot({ nodeVersion: 'Geth/v1' });
  expect(el('btn-send').disabled).toBe(true);
  expect(el('preaudit-bar').textContent).toContain('development node');
});

it('keeps sends locked with a default public bundler or a nonlocal sponsor on a local dev node', async () => {
  const { el } = await boot();
  el('custom-bundler-input').value = '';
  await el('btn-save-rpc').fire();
  expect(el('btn-send').disabled).toBe(true);
  el('custom-bundler-input').value = 'http://localhost:4337';
  el('custom-paymaster-input').value = 'https://offline.invalid';
  await el('btn-save-rpc').fire();
  expect(el('btn-receive').disabled).toBe(true);
  expect(el('preaudit-bar').textContent).toContain('loopback');
});

it('hands a scoped UserOp to an injected guardian, rechecks the switch and normalizes parity before submission', async () => {
  const guardian = '0x3333333333333333333333333333333333333333';
  const { el, rpc, recover } = await boot({ guardian });
  const request = vi.fn().mockResolvedValueOnce([guardian]).mockResolvedValueOnce('0x1')
    .mockResolvedValueOnce(null).mockResolvedValueOnce('0xa4b1').mockResolvedValueOnce([guardian])
    .mockResolvedValueOnce('0x' + '23'.repeat(64) + '01');
  Object.assign(window, { ethereum: { request } });
  await authorizeTransfer(el);
  await vi.waitFor(() => expect(el('send-amount').value).toBe(''));
  expect(request.mock.calls.map(([r]) => r.method)).toEqual(['eth_requestAccounts', 'eth_chainId',
    'wallet_switchEthereumChain', 'eth_chainId', 'eth_accounts', 'eth_signTypedData_v4']);
  const payload = JSON.parse(request.mock.calls.at(-1)![0].params[1]);
  expect(payload).toMatchObject({ primaryType: 'HybridUserOp', domain: { chainId: 42161, verifyingContract: original },
    message: { userOpHash: op, zkNonce: '9007199254740993', authEpoch: '2' } });
  expect(recover).toHaveBeenCalledWith({ ...payload, signature: '0x' + '23'.repeat(64) + '1c' });
  expect(rpc.mock.calls.find(([method]) => method === 'eth_sendUserOperation')?.[1][0].signature)
    .toBe(signed + '23'.repeat(64) + '1c');
});

it('stops before sending a guardian signature that recovers to a different address', async () => {
  const guardian = '0x3333333333333333333333333333333333333333';
  const { el, rpc, recover } = await boot({ guardian });
  recover.mockResolvedValueOnce(original);
  const request = vi.fn().mockResolvedValueOnce([guardian]).mockResolvedValueOnce('0xa4b1')
    .mockResolvedValueOnce('0x' + '23'.repeat(64) + '1b');
  Object.assign(window, { ethereum: { request } });
  await authorizeTransfer(el);
  await vi.waitFor(() => expect(el('send-inline-error').textContent).toContain('does not match'));
  expect(rpc.mock.calls.some(([method]) => method === 'eth_sendUserOperation')).toBe(false);
});

it('lets the user stop waiting without cancelling or resending an accepted operation', async () => {
  const { el, rpc, sessStorage } = await boot();
  const normal = rpc.getMockImplementation()!;
  let reads = 0;
  rpc.mockImplementation(async (method, params) => {
    if (method === 'eth_getUserOperationReceipt' && ++reads === 1) return null;
    return normal(method, params);
  });
  await authorizeTransfer(el);
  await vi.waitFor(() => expect(reads).toBe(1));
  expect(el('btn-check-later').hidden).toBe(false);
  el('btn-check-later').fire();
  const box = el('pending-operation');
  await vi.waitFor(() => expect(box.textContent).toContain(op));
  expect(el('btn-check-later').hidden).toBe(true);
  expect(el('proof-overlay').open).toBe(false);
  expect(sessStorage.size).toBe(1);
  await box.children.at(-1).fire();
  expect(sessStorage.size).toBe(0);
  expect(rpc.mock.calls.filter(([method]) => method === 'eth_sendUserOperation')).toHaveLength(1);
});

it('requires renewed backup acknowledgement after editing the signer configuration', async () => {
  const { el } = await boot();
  el('btn-rotate').fire();
  for (const input of ['rotate-commitments', 'rotate-threshold', 'rotate-mnemonic-input']) {
    el('chk-rotate-saved').checked = true;
    el(input).fire('input');
    expect(el('chk-rotate-saved').checked).toBe(false);
  }
});


it('ignores malformed saved fields, preserves valid overrides and keeps the public gate closed', async () => {
  const { el } = await boot({ localRpc: false, malformedEndpoints: true });
  expect(el('btn-send').disabled).toBe(true);
  expect(el('custom-rpc-input').value).toBe('');
  expect(el('custom-bundler-input').value).toContain('http://localhost:4337');
  expect(el('custom-paymaster-input').value).toBe('');
  expect(el('preaudit-bar').textContent).toContain('Pre-audit safety lock');
});

it('discards a late receipt after lock, without poll errors reappearing in the next session', async () => {
  const { el, rpc, sessStorage } = await boot();
  const normal = rpc.getMockImplementation()!;
  const read = Promise.withResolvers<any>();
  rpc.mockImplementation(async (method, params) => {
    if (method === 'eth_getUserOperationReceipt') return read.promise;
    return normal(method, params);
  });
  await authorizeTransfer(el);
  await vi.waitFor(() => expect(el('btn-check-later').hidden).toBe(false));
  expect(sessStorage.size).toBe(1);
  el('btn-logout').fire();
  await vi.waitFor(() => expect(el('screen-onboard').classes.has('active')).toBe(true));
  read.resolve({ userOpHash: op, success: true, receipt: { transactionHash: tx } });
  await new Promise(resolve => setTimeout(resolve, 0));
  expect(el('global-toast').textContent).toContain('Vault locked');
  expect(el('pending-operation').textContent).toBe('');
  expect(el('send-inline-error').textContent).toBe('');
  expect(sessStorage.size).toBe(0);
  expect(rpc.mock.calls.filter(([method]) => method === 'eth_getUserOperationReceipt')).toHaveLength(1);
});

it('offers a no-wallet trial before making any provider request and shows distinct example outcomes', async () => {
  const { el, rpc } = await boot({ onboarding: true, localRpc: false });
  expect(el('network-status').textContent).toContain('No RPC check');
  await el('trial-verify').fire();
  expect(el('trial-result').textContent).toContain('counter 1 as expected');
  for (const [scenario, phrase] of [['pending','unresolved'], ['bundle','bundle reverted'],
    ['revert','operation reverted'], ['confirmed','individual operation succeeded']]) {
    el('trial-scenario').value = scenario;
    await el('trial-scenario').fire('change');
    expect(el('trial-receipt').textContent).toBe('');
    await el('trial-check').fire();
    expect(el('trial-receipt').textContent).toContain(phrase);
  }
  await el('support-summary').fire();
  expect(JSON.parse(el('support-json').value)).toMatchObject({ state: 'unchecked', policy: 'preview' });
  expect(rpc).not.toHaveBeenCalled();
  expect(fetch).not.toHaveBeenCalled();
});

it('checks a pasted hash without opening a vault, ignores stale replies and redacts support data', async () => {
  const { el, rpc } = await boot({ onboarding: true });
  await el('lookup-operation').fire();
  expect(rpc).not.toHaveBeenCalled();
  el('lookup-hash').value = op;
  rpc.mockResolvedValueOnce(null);
  await el('lookup-operation').fire();
  expect(el('lookup-status').textContent).toMatch(/pending/);
  const later = el('lookup-operation').fire();
  el('lookup-hash').value = tx;
  await el('lookup-hash').fire('input');
  await later;
  expect(el('lookup-status').textContent).toBe('');
  el('lookup-hash').value = op;
  await el('lookup-operation').fire();
  expect(el('lookup-status').textContent).toContain(tx);
  el('disable-paymaster').checked = true;
  await el('disable-paymaster').fire('change');
  await el('btn-save-rpc').fire();
  expect(el('lookup-hash').value).toBe('');
  expect(el('custom-paymaster-input').disabled).toBe(true);
  await el('support-summary').fire();
  const summary = el('support-json').value;
  expect(JSON.parse(summary)).toMatchObject({ schema: 'zkace-support/1', rpc: 'custom', paymasterConfigured: false });
  expect(summary).not.toMatch(/0x|127\.0|http|localhost/);
  await el('btn-reset-rpc').fire();
  expect(el('custom-paymaster-input').disabled).toBe(false);
  expect(el('support-json').value).toBe('');
});

it.each([
  [-32000, 'No definitive acknowledgement', 'ambiguous'],
  [-32500, 'Bundler RPC -32500', 'rpc:-32500'],
  [-32501, 'Bundler RPC -32501', 'rpc:-32501'],
  [429, 'Rate limit reached', 'http:429'],
  [401, 'Check provider access', 'http:401'],
  [403, 'Check provider access', 'http:403'],
] as const)('keeps provider response %i pending without echoing raw data', async (code, hint, supportCode) => {
  const { el, sessStorage } = await boot();
  const originalFetch = fetch;
  vi.stubGlobal('fetch', vi.fn(async (url: string, init: RequestInit) => {
    if (JSON.parse(String(init.body)).method === 'eth_sendUserOperation') {
      if (code > 0) return new Response('private body', { status: code });
      return Response.json({ error: { code, message: 'already known private body' } });
    }
    return originalFetch(url, init);
  }));
  await authorizeTransfer(el);
  const box = el('pending-operation');
  await vi.waitFor(() => expect(box.textContent).toContain(op));
  await vi.waitFor(() => expect(el('send-inline-error').textContent).toContain(hint));
  expect(el('send-inline-error').textContent).not.toContain('private body');
  expect(sessStorage.size).toBe(1);
  await el('support-summary').fire();
  const summary = JSON.parse(el('support-json').value);
  expect(summary.lastSubmissionCode).toBe(supportCode);
  expect(JSON.stringify(summary)).not.toContain('private body');
  await box.children.at(-1).fire();
  expect(sessStorage.size).toBe(0);
  await el('support-summary').fire();
  expect(JSON.parse(el('support-json').value).lastSubmissionCode).toBeUndefined();
});


it('never falls back to public services for an unsupported saved provider and recovers on explicit reset', async () => {
  const { el, getBalance } = await boot({ localRpc: false, invalidUrl: true });
  await el('check-network').fire();
  expect(el('network-status').textContent).toMatch(/save or reset/);
  el('lookup-hash').value = op;
  await el('lookup-operation').fire();
  expect(el('lookup-status').textContent).toMatch(/save or reset/);
  await el('support-summary').fire();
  expect(JSON.parse(el('support-json').value)).toMatchObject({ state: 'settings-blocked', rpc: 'off', bundler: 'off' });
  expect(fetch).not.toHaveBeenCalled();
  expect(getBalance).not.toHaveBeenCalled();
  await el('btn-reset-rpc').fire();
  expect(el('network-status').textContent).toMatch(/primary RPC/);
  expect(getBalance).toHaveBeenCalled();
});


it('preserves the offline trial when the browser denies access to endpoint settings', async () => {
  const { el } = await boot({ storageDenied: true, onboarding: true });
  await el('trial-verify').fire();
  expect(el('trial-result').textContent).toContain('counter 1 as expected');
  await el('btn-reset-rpc').fire();
  await el('check-network').fire();
  expect(el('network-status').textContent).toContain('no provider');
  expect(fetch).not.toHaveBeenCalled();
});
