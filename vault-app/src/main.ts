// ============================================================
// ZK-ACE Vault v2 — Modular Post-Quantum ERC-4337 Wallet
// ============================================================
//
// Pure client-side ERC-4337 v0.7 smart account wallet.
// - Default validator: SPHINCS- C7 (ERC-7913 + Keccak-256, ~106k gas verify, ~258.9k handleOps)
// - Optional validator: True-ZK STARK v2 (128-row CSPRNG-blinded Poseidon2, ~3.93M gas, ~24.5 KB)
// - All PBKDF2 + WASM crypto runs inside an isolated Web Worker; session buffers cleared on lock where supported.
// - STRICT FAIL-CLOSED POLICY: verifies EntryPoint v0.7, CREATE2 deployer, ZkAceAccountFactoryV2
//   (exact bytecode hash + immutables), and active validator bytecode by read-only RPC per chain,
//   AND enforces an explicit pre-audit release gate on public mainnets independent of bytecode match.
// ============================================================

import {
  estimatedGas, activeScheme, checkAccountCode, checkIdentity, confirmOperation, normalizeGuardianSignature, parsePaymasterResponse,
  recoveryAddress, rotationCommitment, sponsorshipFields, PendingOperation, RevertedOperation, SessionChangedError,
  type PaymasterSponsorship,
} from './operations';
import { generateMnemonic, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english';
import QRCode from 'qrcode';
import {
  concat,
  createPublicClient,
  encodeFunctionData,
  formatEther,
  formatUnits,
  getAddress,
  hashMessage,
  recoverTypedDataAddress,
  type TypedData,
  http,
  isAddress,
  parseAbi,
  toHex,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';

import {
  ACCOUNT_V2_ABI,
  CHAINS,
  CREATE2_DEPLOYER,
  ENTRY_POINT_ABI,
  ENTRY_POINT_V07,
  ERC20_ABI,
  FACTORY_V2_ABI,
  V2_CONTRACTS,
  ZERO_ADDRESS,
  ZERO_BYTES32,
  buildHybridEip1271TypedData,
  buildHybridUserOpTypedData,
  buildMultisigConfig,
  computeCounterfactualVaultAddress,
  computePqEip1271Message,
  computePqUserOpMessage,
  isValidSphincsCommitment,
  parseBatchCallsJson,
  parseExactUnits,
  schemeLabel,
  validateEndpointUrl,
  validatorForScheme,
  type ChainConfig,
  type HybridEip1271TypedData,
  type HybridUserOpTypedData,
  type Scheme,
} from './chains';
import { verifyExample, receiptExample, diagnostics, checkReadEndpoints, offlinePreview } from './preview';
import {
  createCheckingReadiness,
  getVaultAccessPolicy,
  PUBLIC_LIVE_RELEASE_ENABLED,
  verifyChainReadiness,
  type ChainReadinessReport,
  type ContractCheckResult,
  type VaultAccessPolicy,
} from './readiness';

// ── Storage Keys ───────────────────────────────────────────

const ENDPOINTS_STORAGE_KEY = 'zkace:v2:endpoints';
const CHAIN_STORAGE_KEY = 'zkace:v2:chain';
const PENDING_OP_STORAGE_PREFIX = 'zkace:v2:pending:';

// ── Types ──────────────────────────────────────────────────

interface EndpointOverrides {
  rpc?: string;
  bundler?: string;
  paymaster?: string;
  disablePaymaster?: boolean;
  needsReview?: boolean;
}

interface AssetBalance {
  unavailable?: boolean;
  id: string;
  symbol: string;
  name: string;
  icon: string;
  decimals: number;
  balance: bigint;
  usdPrice: number;
  tokenAddress: Address | null;
}

interface Eip1193Provider {
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
}

function getEip1193Provider(): Eip1193Provider | null {
  const eth = (window as unknown as { ethereum?: Eip1193Provider }).ethereum;
  return eth && typeof eth.request === 'function' ? eth : null;
}

async function connectEip1193Guardian(): Promise<Address> {
  const provider = getEip1193Provider();
  if (!provider) {
    throw new Error(
      'No injected EIP-1193 wallet detected. Connect a compatible browser wallet or enter the guardian address manually.',
    );
  }
  const accounts = (await provider.request({ method: 'eth_requestAccounts' })) as string[];
  if (!Array.isArray(accounts) || !accounts[0] || !isAddress(accounts[0])) {
    throw new Error('No Ethereum account returned by connected wallet.');
  }
  return getAddress(accounts[0]);
}

async function signHybridTypedDataWithEip1193(
  typedData: HybridUserOpTypedData | HybridEip1271TypedData,
  expectedGuardian: Address,
  expectedChainId: number,
): Promise<Hex> {
  const provider = getEip1193Provider();
  if (!provider) {
    throw new Error(
      `2-of-2 Hybrid vault requires an EIP-712 cosignature from guardian ${expectedGuardian}, but no EIP-1193 browser wallet is available in this browser.`,
    );
  }
  const accounts = (await provider.request({ method: 'eth_requestAccounts' })) as string[];
  const connected = accounts?.[0] && isAddress(accounts[0]) ? getAddress(accounts[0]) : null;
  if (!connected || connected.toLowerCase() !== expectedGuardian.toLowerCase()) {
    throw new Error(
      `Connected wallet (${connected ?? 'none'}) does not match vault 2-of-2 guardian ${expectedGuardian}. Switch accounts in your wallet and retry.`,
    );
  }
  const expectedHexChainId = `0x${expectedChainId.toString(16)}`;
  const observedHexChainId = (await provider.request({ method: 'eth_chainId' })) as string;
  if (Number(BigInt(observedHexChainId)) !== expectedChainId) {
    try {
      await provider.request({
        method: 'wallet_switchEthereumChain',
        params: [{ chainId: expectedHexChainId }],
      });
    } catch {
      throw new Error(
        `Connected wallet is on chain ${Number(BigInt(observedHexChainId))}, expected chain ${expectedChainId}. Switch network in your wallet and retry.`,
      );
    }
    // Switching networks can switch the wallet's selected account too.
    const chain = await provider.request({ method: 'eth_chainId' });
    const active = await provider.request({ method: 'eth_accounts' });
    if (BigInt(String(chain)) !== BigInt(expectedChainId) || !Array.isArray(active) ||
        String(active[0]).toLowerCase() !== expectedGuardian.toLowerCase()) {
      throw new Error('The guardian account or network changed. Reconnect the expected account and try again.');
    }
  }
  const sig = (await provider.request({
    method: 'eth_signTypedData_v4',
    params: [connected, JSON.stringify(typedData)],
  })) as Hex;
  const signature = normalizeGuardianSignature(sig);
  const recovered = await recoverTypedDataAddress<TypedData, typeof typedData.primaryType>({ ...typedData, signature });
  if (recovered.toLowerCase() !== expectedGuardian.toLowerCase()) {
    throw new Error('The returned signature does not match this guardian and EIP-712 request.');
  }
  return signature;
}

interface VaultSession {
  scheme: Scheme;
  watchOnly: boolean;
  multisig?: { threshold: number; sortedSigners: Hex[] };
  initialValidator: Address;
  initialIdCom: Hex;
  existingOnly: boolean;
  stateError?: string;
  activeValidator: Address;
  initialGuardian: Address;
  activeGuardian: Address;
  sphincsCom: Hex;
  starkCom: Hex | null;
  idCom: Hex;
  vaultAddress: Address;
  deployed: boolean;
  zkNonce: bigint;
  authEpoch: bigint;
  paused: boolean;
  pendingIdCom: Hex;
  rotationUnlocksAt: bigint;
  pendingValidator: Address;
  pendingValidatorIdCom: Hex;
  validatorUpgradeUnlocksAt: bigint;
  pendingGuardian: Address;
  guardianUpdatePending: boolean;
  guardianUpdateUnlocksAt: bigint;
}

interface FeeEstimate {
  callGasLimit: bigint;
  verificationGasLimit: bigint;
  preVerificationGas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  totalEstimatedEthWei: bigint;
  source: 'bundler' | 'fallback';
  paymaster?: PaymasterSponsorship;
}

// ── Web Worker RPC Client ──────────────────────────────────

let worker: Worker | null = null;
let workerReqId = 0;
const workerPending = new Map<number, { resolve: (v: any) => void; reject: (e: Error) => void }>();

function getWorker(): Worker {
  if (!worker) {
    worker = new Worker(new URL('./crypto-worker.ts', import.meta.url), { type: 'module' });
    const client = worker;
    worker.onmessage = (ev: MessageEvent) => {
      if (client !== worker) return;
      const { id, ok, result, error } = ev.data as {
        id: number;
        ok: boolean;
        result?: any;
        error?: string;
      };
      const entry = workerPending.get(id);
      if (!entry) return;
      workerPending.delete(id);
      if (ok) entry.resolve(result);
      else entry.reject(new Error(error || 'Worker crypto operation failed'));
    };
    worker.onerror = (ev) => {
      if (client !== worker) return;
      const err = new Error(ev.message || 'Crypto worker crashed');
      for (const [, entry] of workerPending) entry.reject(err);
      workerPending.clear();
      worker?.terminate();
      worker = null;
      if (session && !session.watchOnly) void lockVault('Crypto worker stopped. Import your vault again.');
    };
  }
  return worker;
}

function callWorker<T = any>(type: string, payload?: unknown): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const id = ++workerReqId;
    const client = getWorker();
    const timeout = window.setTimeout(() => {
      if (!workerPending.has(id) || worker !== client) return;
      const error = new Error('Crypto worker timed out. Retry the operation.');
      for (const entry of workerPending.values()) entry.reject(error);
      workerPending.clear();
      client.terminate();
      worker = null;
      if (session && !session.watchOnly) void lockVault('Crypto worker timed out. Import the vault again.');
    }, type === 'lock' ? 1500 : 120_000);
    workerPending.set(id, {
      resolve: value => { window.clearTimeout(timeout); resolve(value); },
      reject: error => { window.clearTimeout(timeout); reject(error); },
    });
    try {
      client.postMessage({ id, type, payload });
    } catch (error) {
      workerPending.delete(id);
      window.clearTimeout(timeout);
      reject(error);
    }
  });
}

// ── Global App State ───────────────────────────────────────

let activeChainSlug: ChainConfig['slug'] = loadSavedChain();
let selectedScheme: Scheme = 'sphincs-c7';
let selectedCustodyMode: 'pure-pq' | 'hybrid-2of2' = 'pure-pq';
let sendMode: 'transfer' | 'contract' | 'batch' = 'transfer';
let session: VaultSession | null = null;
let airgapPending: {
  resolve: (sig: Hex) => void;
  reject: (err: Error) => void;
  validate: (sig: Hex) => Promise<void>;
} | null = null;
let sessionGeneration = 0;
let readinessGeneration = 0;
let refreshGeneration = 0;
let estimateGeneration = 0;
let endpointFormChain: string | undefined;
let signing = false;
let receiptPoll: AbortController | undefined;
let lastSubmissionCode: string | undefined;
const pendingOps = new Map<string, Hex>();
// Keep this tab on the endpoints it verified until a local Settings change or reload.
let endpoints = getAllEndpointOverrides();
let localNodeConfirmed = false;
let qrGeneration = 0;
let pendingCreateMnemonic: string | null = null;

// Fail closed from first frame until live read-only bytecode verification passes
let activeReadiness: ChainReadinessReport = offlinePreview(CHAINS[activeChainSlug].id);

const IDLE_LOCK_MS = 15 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 45_000;

let assetBalances: AssetBalance[] = [];
let usdPrices: Record<string, number> = {};
let lastFeeEstimate: FeeEstimate | null = null;
let estimateTimer: number | null = null;
let refreshInterval: number | null = null;
let idleLockTimer: number | null = null;
let clipboardClearTimer: number | null = null;

function resetIdleTimer() {
  if (idleLockTimer) {
    window.clearTimeout(idleLockTimer);
    idleLockTimer = null;
  }
  if (session) {
    idleLockTimer = window.setTimeout(() => {
      if (session) {
        void lockVault('Auto-locked after 15 minutes. Clear any recovery words from your clipboard.');
      }
    }, IDLE_LOCK_MS);
  }
}

// ── DOM Helper ─────────────────────────────────────────────

const $ = <T extends HTMLElement = HTMLElement>(id: string) =>
  document.getElementById(id) as T;

function currentScheme(): Scheme {
  return session?.scheme ?? selectedScheme;
}

function isLoopback(url: string) {
  try {
    const { hostname } = new URL(url);
    return hostname === '127.0.0.1' || hostname === 'localhost';
  } catch {
    return false;
  }
}

function localEndpointsOnly() {
  return isLoopback(getRpcUrl()) && isLoopback(getBundlerUrl()) &&
    (!getPaymasterUrl() || isLoopback(getPaymasterUrl()));
}

function currentPolicy(): VaultAccessPolicy {
  const policy = getVaultAccessPolicy(activeReadiness, currentScheme(), getActiveChain().name, {
    isLocalRpc: localNodeConfirmed && localEndpointsOnly(),
  });
  if (activeReadiness.status === 'verified' && !PUBLIC_LIVE_RELEASE_ENABLED && !policy.depositsEnabled &&
      isLoopback(getRpcUrl()) && activeReadiness.schemeVerified[currentScheme()]) {
    policy.blockReason = 'Local simulation requires a recognized development node, a loopback bundler and a loopback paymaster if used. Check Settings. Do NOT send real funds.';
  }
  if (!session?.stateError || activeReadiness.status !== 'verified') return policy;
  return {
    ...policy, canSend: false, canReceive: false, canExecuteSecurityTx: false, depositsEnabled: false,
    canDisplayDepositAddress: false, canRenderQr: false, modeLabel: 'Vault unavailable', blockReason: session.stateError,
  };
}

function toggleDialog(id: string, open: boolean) {
  const dialog = $<HTMLDialogElement>(id);
  if (open && !dialog.open) dialog.showModal();
  if (!open && dialog.open) dialog.close();
  dialog.classList.toggle('active', open);
}

function showOverlay(status: string, detail: string) {
  $('proof-status').textContent = status;
  $('proof-detail').textContent = detail;
  toggleDialog('proof-overlay', true);
}

function hideOverlay() {
  $('btn-check-later').hidden = true;
  toggleDialog('proof-overlay', false);
}

function showToast(
  kind: 'success' | 'error' | 'warn' | 'info',
  message: string,
  link?: { href: string; label: string },
) {
  const container = $('global-toast');
  container.textContent = '';
  const div = document.createElement('div');
  div.className = `alert alert-${kind}`;
  div.appendChild(document.createTextNode(message));
  if (link) {
    div.appendChild(document.createTextNode(' '));
    const a = document.createElement('a');
    a.href = link.href;
    a.target = '_blank';
    a.rel = 'noopener';
    a.textContent = link.label;
    div.appendChild(a);
  }
  container.appendChild(div);
  window.setTimeout(() => {
    if (container.contains(div)) container.removeChild(div);
  }, 12000);
}

function showScreen(name: string) {
  document.querySelectorAll('.screen').forEach((el) => el.classList.remove('active'));
  const target = $(`screen-${name}`);
  if (target) {
    target.classList.add('active');
    target.tabIndex = -1;
    target.focus();
  }

  document.querySelectorAll('.nav-tab').forEach((btn) => {
    const selected = btn.getAttribute('data-screen') === name;
    btn.classList.toggle('active', selected);
    if (selected) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  });

  const loggedIn = Boolean(session);
  if (name !== 'onboard') $<HTMLDetailsElement>('support').open = false;
  $('nav-tabs').style.display = loggedIn ? 'flex' : 'none';
  $('btn-logout').style.display = loggedIn ? 'flex' : 'none';

  if (name === 'receive' && session) void renderReceiveScreen();
  if (name === 'send' && session) {
    populateSendAssets();
    renderSendReadiness();
    scheduleFeeEstimate();
  }
  if (name === 'settings' && session) renderSettings();
}

// ── Endpoint & RPC Helpers ─────────────────────────────────

function loadSavedChain(): ChainConfig['slug'] {
  try {
    const saved = localStorage.getItem(CHAIN_STORAGE_KEY);
    if (saved && Object.prototype.hasOwnProperty.call(CHAINS, saved)) return saved as ChainConfig['slug'];
  } catch {
    // ignore
  }
  return 'arbitrum';
}

function getAllEndpointOverrides(): Record<string, EndpointOverrides> {
  try {
    const raw = localStorage.getItem(ENDPOINTS_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid settings');
    const valid: Record<string, EndpointOverrides> = {};
    for (const slug of Object.keys(CHAINS)) {
      if (parsed?.[slug]?.disablePaymaster === true) valid[slug] = { disablePaymaster: true };
      if (parsed[slug]?.needsReview === true) (valid[slug] ??= {}).needsReview = true;
      for (const field of ['rpc', 'bundler', 'paymaster'] as const) {
        const value = parsed?.[slug]?.[field];
        if (value == null || value === '' || (value === false && field === 'paymaster')) continue;
        if (typeof value !== 'string' || !value.trim()) {
          (valid[slug] ??= {}).needsReview = true;
          continue;
        }
        try {
          const url = validateEndpointUrl(value);
          (valid[slug] ??= {})[field] = url;
        } catch {
          // Preserve other fields, but never silently fall back from a saved provider.
          (valid[slug] ??= {}).needsReview = true;
        }
      }
    }
    return valid;
  } catch {
    return Object.fromEntries(Object.keys(CHAINS).map(slug => [slug, { needsReview: true }]));
  }
}

function getActiveChain(): ChainConfig {
  return CHAINS[activeChainSlug];
}

const endpointWarning = 'Saved network settings unavailable or unsupported. Review and save or reset before using a provider.';
function needsEndpointReview() {
  return Boolean(endpoints[activeChainSlug]?.needsReview);
}

function isUsingCustomRpc(slug: ChainConfig['slug'] = activeChainSlug): boolean {
  return Boolean(endpoints[slug]?.rpc);
}

function getRpcUrl(slug: ChainConfig['slug'] = activeChainSlug): string {
  return endpoints[slug]?.rpc || CHAINS[slug].defaultRpc;
}

function getBundlerUrl(slug: ChainConfig['slug'] = activeChainSlug): string {
  return endpoints[slug]?.bundler || CHAINS[slug].defaultBundlerRpc;
}

function getPaymasterUrl(slug: ChainConfig['slug'] = activeChainSlug): string {
  if (endpoints[slug]?.disablePaymaster) return '';
  return endpoints[slug]?.paymaster || CHAINS[slug].defaultPaymasterRpc || '';
}

let selectedRead: { url: string; index: number } | undefined;
function getPublicClient(url = selectedRead?.url ?? getRpcUrl()): PublicClient {
  return createPublicClient({
    chain: getActiveChain().viemChain,
    transport: http(url, { timeout: 6000, retryCount: 0 }),
  });
}

// ── Read-Only Bytecode Verification (Fail-Closed) ──────────

function describeContractCheck(check: ContractCheckResult, extraOk?: string): string {
  if (activeReadiness.chainIdObserved === null && activeReadiness.status === 'preview-only' && !activeReadiness.rpcError) {
    return check.address + ' · Not checked';
  }
  if (activeReadiness.status === 'checking') return `${check.address} · Checking RPC...`;
  if (activeReadiness.rpcError) return check.address + ' · RPC unavailable';
  if (!activeReadiness.chainIdMatched) return check.address + ' · Wrong network';
  if (!check.hasCode) return `${check.address} · MISSING (not deployed)`;
  if (!check.bytecodeMatched) return `${check.address} · BYTECODE MISMATCH`;
  return `${check.address} · VERIFIED${extraOk ? ` (${extraOk})` : ''}`;
}

function applyReadinessToUi() {
  const cfg = getActiveChain();
  const policy = currentPolicy();
  const customRpc = isUsingCustomRpc();
  renderEndpointForm();
  const source = needsEndpointReview() ? 'no provider' : customRpc ? 'custom RPC' : selectedRead?.index ? 'fallback RPC ' + selectedRead.index : 'primary RPC';
  const outcome = needsEndpointReview() ? endpointWarning : activeReadiness.status === 'checking' ? 'Checking…'
    : activeReadiness.rpcError ? 'RPC unavailable. Check settings and retry.'
    : activeReadiness.status === 'verified' ? 'Components matched for at least one scheme. Check the preview lock above.'
    : activeReadiness.reasons[0];
  $('network-status').textContent = cfg.name + ' · ' + source + ' · ' + outcome +
    (needsEndpointReview() ? '' : getPaymasterUrl() ? ' Sponsorship provider configured.' : ' Sponsorship off.');
  $<HTMLButtonElement>('check-network').disabled = activeReadiness.status === 'checking';
  $<HTMLTextAreaElement>('support-json').value = '';

  // Header dot & dropdown option text
  const dot = $('chain-dot');
  dot.classList.remove('live', 'checking');
  if (activeReadiness.status === 'checking') {
    dot.classList.add('checking');
  } else if (policy.depositsEnabled && !customRpc) {
    dot.classList.add('live');
  } else if (policy.depositsEnabled && customRpc) {
    dot.classList.add('checking');
  }

  const sel = $<HTMLSelectElement>('chain-select');
  for (const opt of Array.from(sel.options)) {
    const slug = opt.value as ChainConfig['slug'];
    const name = CHAINS[slug].name;
    if (slug === activeChainSlug) {
      if (activeReadiness.status === 'checking') opt.textContent = `${name} (Checking...)`;
      else if (policy.depositsEnabled && customRpc) opt.textContent = `${name} (Custom RPC)`;
      else if (policy.depositsEnabled) opt.textContent = `${name} (Verified)`;
      else opt.textContent = `${name} (Preview)`;
    } else {
      opt.textContent = `${name} (Preview)`;
    }
  }

  // Top pre-audit & preview banner
  const bar = $('preaudit-bar');
  bar.textContent = '';
  const span = document.createElement('span');
  const strong = document.createElement('strong');
  if (activeReadiness.status === 'checking') {
    strong.textContent = 'Checking RPC · Pre-Audit v2: ';
    span.append(
      strong,
      `Verifying ${cfg.name} contract bytecode via read-only RPC. Deposits, QR codes and transfers remain disabled during verification and on pre-audit public networks.`,
    );
  } else if (!policy.depositsEnabled) {
    strong.textContent = needsEndpointReview() ? 'Pre-audit safety lock · Deposits disabled. ' : `Preview Only (${cfg.name}) · Deposits Disabled: `;
    span.append(
      strong,
      policy.blockReason,
    );
  } else if (customRpc) {
    strong.textContent = 'Custom RPC · Pre-Audit v2: ';
    span.append(
      strong,
      `Matched v2 bytecode. Check your local simulation endpoints. Do NOT send real funds.`,
    );
  } else {
    strong.textContent = 'Pre-Audit v2 (Bytecode Verified): ';
    span.append(
      strong,
      `Exact v2 contract bytecode verified on ${cfg.name}. Pre-audit software. Do not send real funds.`,
    );
  }
  bar.appendChild(span);

  renderChainDeployBanner();
  renderContractAddresses();
  if (session) {
    renderDashboard();
    renderSendReadiness();
    void renderReceiveScreen();
    renderSettings();
  }
}

async function runChainReadinessCheck(expectedGen?: number) {
  const myReadinessGen = ++readinessGeneration;
  const cfg = getActiveChain();

  // Fail closed immediately before issuing RPC calls
  localNodeConfirmed = false;
  selectedRead = undefined;
  if (needsEndpointReview()) {
    activeReadiness = { ...offlinePreview(cfg.id), reasons: [endpointWarning] };
    applyReadinessToUi();
    return;
  }
  activeReadiness = createCheckingReadiness(cfg.id);
  applyReadinessToUi();

  const current = () => myReadinessGen === readinessGeneration &&
    (expectedGen === undefined || expectedGen === sessionGeneration);
  const urls = isUsingCustomRpc() ? [getRpcUrl()] : [cfg.defaultRpc, ...cfg.fallbackRpcs];
  const checked = await checkReadEndpoints(urls, url => {
    const client = getPublicClient(url);
    return verifyChainReadiness({
      getChainId: () => client.getChainId(),
      getCode: args => client.getCode(args),
      readContract: args => client.readContract(args) as Promise<Address>,
    }, cfg.id);
  }, current);
  if (!checked || !current()) return;
  const { report, url, index } = checked;
  const client = getPublicClient(url);

  let developmentNode = false;
  if (report.status === 'verified' && localEndpointsOnly()) {
    try {
      const version = await client.request({ method: 'web3_clientVersion' });
      developmentNode = /^(anvil|hardhat|ganache)(?:[\/ -]|$)/i.test(version);
    } catch {
      // A loopback URL alone may point to a public chain proxy.
    }
  }
  if (myReadinessGen !== readinessGeneration) return;
  if (expectedGen !== undefined && expectedGen !== sessionGeneration) return;

  selectedRead = { url, index };
  localNodeConfirmed = developmentNode;
  activeReadiness = report;
  // An account-specific check must finish before revealing addresses.
  if (expectedGen === undefined) applyReadinessToUi();
}

function renderChainDeployBanner() {
  const box = $('chain-deploy-banner');
  box.textContent = '';
  if (!session) return;

  const policy = currentPolicy();
  if (!policy.depositsEnabled) {
    const div = document.createElement('div');
    div.className = activeReadiness.status === 'checking' ? 'alert alert-warn' : 'alert alert-error';
    div.textContent = policy.blockReason;
    box.appendChild(div);
  } else if (isUsingCustomRpc()) {
    const div = document.createElement('div');
    div.className = 'alert alert-warn';
    div.textContent =
      `Connected to custom RPC. Exact v2 bytecode matched on this custom endpoint, ` +
      `but public mainnet deployments remain separate.`;
    box.appendChild(div);
  }
}

function renderContractAddresses() {
  const immNote = activeReadiness.factoryImmutablesVerified ? 'codehash + immutables' : 'immutables unverified';
  $('addr-factory').textContent = describeContractCheck(activeReadiness.factoryV2, immNote);
  $('addr-sphincs').textContent = describeContractCheck(activeReadiness.sphincsC7Validator, 'codehash');
  $('addr-stark').textContent = describeContractCheck(activeReadiness.starkVerifierV2, 'codehash');
  $('addr-multisig').textContent = describeContractCheck(activeReadiness.pqMultisigValidator, 'codehash');
  $('addr-sc').textContent = describeContractCheck(activeReadiness.senderCreator, 'codehash');
  $('addr-ep').textContent = describeContractCheck(activeReadiness.entryPoint, 'codehash');
  $('addr-c2').textContent = describeContractCheck(activeReadiness.create2Deployer, 'codehash');
}

// ── Prices & Balances ──────────────────────────────────────

async function fetchUsdPrices(): Promise<void> {
  usdPrices = {};
  if (needsEndpointReview() || isUsingCustomRpc()) return;
  const gen = sessionGeneration;
  const ids = new Set<string>(['ethereum']);
  for (const t of getActiveChain().tokens) ids.add(t.coingeckoId);
  try {
    const url = `https://api.coingecko.com/api/v3/simple/price?ids=${Array.from(ids).join(',')}&vs_currencies=usd`;
    const res = await fetch(url, { signal: AbortSignal.timeout(8_000) });
    if (!res.ok) return;
    const data = (await res.json()) as Record<string, { usd?: number }>;
    if (gen !== sessionGeneration) return;
    for (const [id, v] of Object.entries(data)) {
      if (typeof v?.usd === 'number') usdPrices[id] = v.usd;
    }
  } catch {
    // non-fatal
  }
}

async function refreshVaultState() {
  if (!session) return;
  const gen = sessionGeneration;
  const revision = ++refreshGeneration;
  const stale = () => gen !== sessionGeneration || revision !== refreshGeneration || !session;
  const current = { ...session };
  session.stateError = 'Checking vault identity…';
  const cfg = getActiveChain();

  await runChainReadinessCheck(gen);
  if (stale()) return;

  if (activeReadiness.status !== 'verified') {
    // Do not display live balances/deployment state as depositable when unverified
    if (session) session.stateError = 'Network verification unavailable.';
    assetBalances = [
      {
        id: 'ETH',
        symbol: 'ETH',
        name: 'Ether',
        icon: 'Ξ',
        decimals: 18,
        balance: 0n,
        usdPrice: usdPrices.ethereum || 0,
        tokenAddress: null,
      },
      ...cfg.tokens.map((tok) => ({
        id: tok.address,
        symbol: tok.symbol,
        name: tok.name,
        icon: tok.icon,
        decimals: tok.decimals,
        balance: 0n,
        usdPrice: usdPrices[tok.coingeckoId] || 0,
        tokenAddress: tok.address,
      })),
    ];
    applyReadinessToUi();
    return;
  }

  const client = getPublicClient();
  try {
    const [code, ethBalance] = await Promise.all([
      client.getCode({ address: current.vaultAddress }),
      client.getBalance({ address: current.vaultAddress }),
    ]);
    if (stale()) return;

    const isDeployed = checkAccountCode(code, current.existingOnly);
    current.deployed = isDeployed;

    if (isDeployed) {
      const [
        onChainValidator,
        onChainIdCom,
        onChainGuardian,
        zkNonce,
        authEpoch,
        paused,
        pendingIdCom,
        rotationUnlocksAt,
        pendingValidator,
        pendingValidatorIdCom,
        validatorUpgradeUnlocksAt,
        pendingGuardian,
        guardianUpdatePending,
        guardianUpdateUnlocksAt,
      ] = await Promise.all([
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'validator' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'idCom' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'guardian' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'zkNonce' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'authEpoch' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'paused' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'pendingIdCom' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'rotationUnlocksAt' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'pendingValidator' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'pendingValidatorIdCom' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'validatorUpgradeUnlocksAt' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'pendingGuardian' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'guardianUpdatePending' }),
        client.readContract({ address: current.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'guardianUpdateUnlocksAt' }),
      ]);
      if (stale()) return;

      current.activeValidator = getAddress(onChainValidator);
      current.idCom = onChainIdCom;
      current.activeGuardian = getAddress(onChainGuardian);
      current.zkNonce = zkNonce;
      current.authEpoch = BigInt(authEpoch);
      current.paused = paused;
      current.pendingIdCom = pendingIdCom;
      current.rotationUnlocksAt = rotationUnlocksAt;
      current.pendingValidator = getAddress(pendingValidator);
      current.pendingValidatorIdCom = pendingValidatorIdCom;
      current.validatorUpgradeUnlocksAt = validatorUpgradeUnlocksAt;
      current.pendingGuardian = getAddress(pendingGuardian);
      current.guardianUpdatePending = guardianUpdatePending;
      current.guardianUpdateUnlocksAt = guardianUpdateUnlocksAt;

      current.scheme = activeScheme(current.activeValidator);
    } else {
      current.idCom = current.initialIdCom;
      current.scheme = activeScheme(current.initialValidator);
      current.activeValidator = current.initialValidator;
      current.activeGuardian = current.initialGuardian;
      current.zkNonce = 0n;
      current.authEpoch = 0n;
      current.paused = false;
      current.pendingIdCom = ZERO_BYTES32;
      current.rotationUnlocksAt = 0n;
      current.pendingValidator = ZERO_ADDRESS;
      current.pendingValidatorIdCom = ZERO_BYTES32;
      current.validatorUpgradeUnlocksAt = 0n;
      current.pendingGuardian = ZERO_ADDRESS;
      current.guardianUpdatePending = false;
      current.guardianUpdateUnlocksAt = 0n;
    }

    if (!activeReadiness.schemeVerified[current.scheme]) {
      throw new Error('Active validator has not been verified on this network.');
    }
    if (current.scheme === 'stark-v2' && !current.watchOnly && !current.starkCom) {
      current.starkCom = (await callWorker<{ starkCom: Hex }>('computeStarkCommitment')).starkCom;
    }
    checkIdentity(current);
    if (stale()) return;
    const tokenResults = await Promise.all(
      cfg.tokens.map(async (tok) => {
        try {
          const bal = await client.readContract({
            address: tok.address,
            abi: ERC20_ABI,
            functionName: 'balanceOf',
            args: [current.vaultAddress],
          });
          return { tok, bal };
        } catch {
          return { tok, bal: null };
        }
      }),
    );
    if (stale()) return;

    assetBalances = [
      {
        id: 'ETH',
        symbol: 'ETH',
        name: 'Ether',
        icon: 'Ξ',
        decimals: 18,
        balance: ethBalance,
        usdPrice: usdPrices.ethereum || 0,
        tokenAddress: null,
      },
      ...tokenResults.map(({ tok, bal }) => ({
        id: tok.address,
        symbol: tok.symbol,
        name: tok.name,
        icon: tok.icon,
        decimals: tok.decimals,
        balance: bal ?? 0n,
        unavailable: bal == null,
        usdPrice: usdPrices[tok.coingeckoId] || 0,
        tokenAddress: tok.address,
      })),
    ];

    current.stateError = undefined;
    Object.assign(session!, current);
    applyReadinessToUi();
    if ($('screen-send').classList.contains('active')) {
      populateSendAssets();
      if (!signing) scheduleFeeEstimate();
    }
  } catch (err) {
    if (stale()) return;
    session!.stateError = 'Could not confirm vault state. ' + (err instanceof Error ? err.message : String(err));
    assetBalances = [];
    applyReadinessToUi();
  }
}

// ── Rendering ──────────────────────────────────────────────

function formatTrimmed(value: bigint, decimals: number, maxFrac = 6): string {
  const full = formatUnits(value, decimals);
  const [intPart, fracPart = ''] = full.split('.');
  const trimmed = fracPart.slice(0, maxFrac).replace(/0+$/, '');
  return trimmed ? `${intPart}.${trimmed}` : intPart;
}

function formatUsd(n: number): string {
  return `$${n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function renderDashboard() {
  if (!session) return;
  const cfg = getActiveChain();
  const policy = currentPolicy();

  const addrEl = $('vault-addr-display');
  const copyBtn = $<HTMLButtonElement>('btn-copy-addr');
  const explorerLink = $<HTMLAnchorElement>('btn-explorer-addr');
  const multiNote = $('multichain-note');

  // FAIL-CLOSED: never render raw 0x... deposit address, Copy, or Explorer when unverified
  if (policy.canDisplayDepositAddress) {
    addrEl.textContent = session.vaultAddress;
    copyBtn.style.display = 'inline-flex';
    copyBtn.disabled = false;
    explorerLink.style.display = 'inline-flex';
    explorerLink.href = `${cfg.explorerUrl}/address/${session.vaultAddress}`;
    multiNote.textContent = isUsingCustomRpc()
      ? `Custom RPC · Use only local test fixtures.`
      : `Bytecode verified on ${cfg.name}. Same deterministic CREATE2 address across verified v2 chains.`;
  } else {
    addrEl.textContent = `${policy.modeLabel} (${cfg.name})`;
    copyBtn.style.display = 'none';
    copyBtn.disabled = true;
    explorerLink.style.display = 'none';
    explorerLink.href = '#';
    multiNote.textContent = 'Deposit address hidden · ' + policy.modeLabel + '. Do NOT send real funds.';
  }

  // Send & Receive buttons strictly disabled when unverified
  const sendBtn = $<HTMLButtonElement>('btn-send');
  const recvBtn = $<HTMLButtonElement>('btn-receive');
  sendBtn.disabled = !policy.canSend;
  recvBtn.disabled = !policy.canReceive;
  $('btn-send-label').textContent = policy.canSend ? 'Send' : 'Send (Locked)';
  $('btn-receive-label').textContent = policy.canReceive ? 'Receive' : 'Receive (Locked)';
  $('assets-section-label').textContent = policy.canSend
    ? 'Assets (Click to Send)'
    : 'Assets (Preview Only — Transfers Disabled)';

  const ethAsset = assetBalances[0];
  const ethVal = ethAsset ? Number(formatEther(ethAsset.balance)) : 0;
  let totalUsd = 0;
  for (const a of assetBalances) {
    totalUsd += Number(formatUnits(a.balance, a.decimals)) * a.usdPrice;
  }

  $('balance-eth').textContent = policy.depositsEnabled ? `${ethVal.toFixed(4)} ETH` : 'Preview Only';
  $('balance-usd').textContent = !policy.depositsEnabled
    ? `${cfg.name} · Deposits Disabled`
    : totalUsd > 0
      ? `${formatUsd(totalUsd)} total`
      : `${cfg.name} · ${session.deployed ? 'Deployed' : 'Counterfactual'}`;

  const isHybrid = session.activeGuardian !== ZERO_ADDRESS;
  const airgapTag = session.watchOnly ? ' · Air-Gapped' : '';
  const msTag = session.multisig ? `${session.multisig.threshold}-of-${session.multisig.sortedSigners.length} PQ Multisig` : 'M-of-N PQ Multisig';
  $('dashboard-scheme-badge').textContent = !policy.depositsEnabled
    ? `${policy.modeLabel}`
    : session.paused
      ? 'PAUSED · Vault Frozen'
      : session.scheme === 'pq-multisig'
        ? `${msTag}${isHybrid ? ' + ECDSA' : ''}${airgapTag}`
        : session.scheme === 'sphincs-c7'
          ? (isHybrid ? '2-of-2 Hybrid · SPHINCS⁻ C7 + ECDSA' : 'SPHINCS⁻ C7 (ERC-7913) · Pure PQ') + airgapTag
          : (isHybrid ? '2-of-2 Hybrid · STARK v2 + ECDSA' : 'True-ZK STARK v2 · Pure PQ') + airgapTag;

  const list = $('asset-list');
  list.textContent = '';
  for (const asset of assetBalances) {
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'asset-row';
    row.disabled = !policy.canSend || Boolean(asset.unavailable);
    if (row.disabled) {
      row.style.cursor = 'default';
      row.style.opacity = '0.6';
    } else {
      row.addEventListener('click', () => {
        if (!currentPolicy().canSend) return;
        showScreen('send');
        const sel = $<HTMLSelectElement>('send-asset');
        sel.value = asset.id;
        updateSendAssetMeta();
        scheduleFeeEstimate();
      });
    }

    const icon = document.createElement('div');
    icon.className = 'asset-icon';
    icon.textContent = asset.icon;

    const info = document.createElement('div');
    info.className = 'asset-info';
    const nameEl = document.createElement('div');
    nameEl.className = 'asset-name';
    nameEl.textContent = asset.name;
    const symEl = document.createElement('div');
    symEl.className = 'asset-symbol';
    symEl.textContent = asset.symbol;
    info.append(nameEl, symEl);

    const bal = document.createElement('div');
    bal.className = 'asset-balance';
    const amtEl = document.createElement('div');
    amtEl.className = 'asset-amount';
    amtEl.textContent = policy.depositsEnabled
      ? formatTrimmed(asset.balance, asset.decimals, asset.decimals <= 6 ? 2 : 5)
      : '—';
    const usdEl = document.createElement('div');
    usdEl.className = 'asset-usd';
    const usd = Number(formatUnits(asset.balance, asset.decimals)) * asset.usdPrice;
    usdEl.textContent = !policy.depositsEnabled ? 'Locked' : asset.usdPrice ? formatUsd(usd) : 'USD unavailable';
    bal.append(amtEl, usdEl);

    row.append(icon, info, bal);
    if (asset.unavailable) {
      amtEl.textContent = 'Unavailable';
      usdEl.textContent = 'RPC error';
    }
    list.appendChild(row);
  }
}

async function renderReceiveScreen() {
  if (!session) return;
  const cfg = getActiveChain();
  const policy = currentPolicy();
  const qr = ++qrGeneration;
  const qrContainer = $('qr-display');
  const addrEl = $('receive-addr');
  const copyBtn = $<HTMLButtonElement>('btn-copy-receive');
  const noteEl = $('receive-chain-note');

  // FAIL-CLOSED: never generate QR or reveal deposit address when unverified
  if (!policy.canRenderQr || !policy.canDisplayDepositAddress) {
    qrContainer.className = 'qr-locked';
    qrContainer.textContent = '';
    const icon = document.createElement('div');
    icon.style.fontSize = '1.8rem';
    icon.textContent = '🔒';
    const title = document.createElement('strong');
    title.textContent = 'Deposits Disabled';
    const desc = document.createElement('span');
    desc.textContent = `${cfg.name} is Preview Only. Do NOT send real funds.`;
    qrContainer.append(icon, title, desc);

    addrEl.textContent = 'Address hidden · ' + policy.modeLabel;
    copyBtn.style.display = 'none';
    copyBtn.disabled = true;
    noteEl.textContent = policy.blockReason;
    return;
  }

  qrContainer.className = 'qr-box';
  addrEl.textContent = session.vaultAddress;
  copyBtn.style.display = 'inline-flex';
  copyBtn.disabled = false;
  noteEl.textContent = isUsingCustomRpc()
    ? `Custom RPC simulation. Use test fixtures only.`
    : `Bytecode verified on ${cfg.name}. Vault deploys on your first outgoing transaction. Pre-audit software. Do not send real funds.`;

  try {
    qrContainer.textContent = '';
    const canvas = document.createElement('canvas');
    await QRCode.toCanvas(canvas, session.vaultAddress, {
      width: 196,
      margin: 2,
      color: { dark: '#08080E', light: '#FFFFFF' },
    });
    if (qr === qrGeneration && session && currentPolicy().canRenderQr) qrContainer.appendChild(canvas);
  } catch {
    if (qr === qrGeneration) qrContainer.textContent = 'QR unavailable';
  }
}

function renderSendReadiness() {
  const policy = currentPolicy();
  const disabled = !policy.canSend;

  $<HTMLSelectElement>('send-asset').disabled = disabled;
  $<HTMLInputElement>('send-to').disabled = disabled;
  $<HTMLInputElement>('send-amount').disabled = disabled;
  $<HTMLButtonElement>('btn-send-max').disabled = disabled;
  $<HTMLInputElement>('exec-target').disabled = disabled;
  $<HTMLInputElement>('exec-value').disabled = disabled;
  $<HTMLTextAreaElement>('exec-data').disabled = disabled;
  $<HTMLTextAreaElement>('batch-json-input').disabled = disabled;
  $<HTMLButtonElement>('btn-authorize').disabled = disabled;

  const errBox = $('send-policy-error');
  if (disabled) {
    errBox.dataset.readiness = 'true';
    errBox.textContent = '';
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = policy.blockReason;
    errBox.appendChild(d);
    $('fee-estimate').textContent = 'Disabled (Preview Only)';
    $('fee-source').textContent = 'Unverified network';
  } else if (errBox.dataset.readiness === 'true') {
    delete errBox.dataset.readiness;
    errBox.textContent = '';
    $('fee-estimate').textContent = 'Enter transfer details';
    $('fee-source').textContent = '—';
  }
}

function formatCountdown(unlockTs: bigint): string {
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  if (unlockTs <= nowSec) return 'UNLOCKED — ready to confirm';
  const diff = Number(unlockTs - nowSec);
  const h = Math.floor(diff / 3600);
  const m = Math.floor((diff % 3600) / 60);
  return `${h}h ${m}m remaining`;
}

function renderSettings() {
  if (!session) return;
  const policy = currentPolicy();
  const nowSec = BigInt(Math.floor(Date.now() / 1000));

  $('settings-deployed').textContent = !policy.depositsEnabled
    ? policy.modeLabel + ' on ' + getActiveChain().name + '. ' + policy.blockReason
    : session.deployed
      ? `Deployed on ${getActiveChain().name}`
      : `Counterfactual on ${getActiveChain().name} (deploys on first UserOp)`;
  $('settings-validator').textContent = `${schemeLabel(session.scheme)} · ${session.activeValidator}`;
  const isHybrid = session.activeGuardian !== ZERO_ADDRESS;
  $('settings-guardian').textContent = isHybrid
    ? `2-of-2 Hybrid (ECDSA + PQ) · Guardian ${session.activeGuardian}`
    : 'Pure Post-Quantum (Zero ECDSA · guardian = 0x000...000)';
  $('settings-idcom').textContent = `${session.idCom} (public commitment — NOT a deposit address)`;
  if (session.stateError) {
    $('settings-validator').textContent = 'Unverified';
    $('settings-guardian').textContent = 'Unverified';
    $('settings-idcom').textContent = 'Current identity unverified';
  }
  $('settings-nonce').textContent = session.zkNonce.toString();
  $('settings-auth-epoch').textContent = session.authEpoch.toString();

  const hasPendingRot = !session.stateError && session.pendingIdCom !== ZERO_BYTES32;
  const hasPendingUpg = !session.stateError && session.pendingValidator !== ZERO_ADDRESS;
  const hasPendingGuard = !session.stateError && session.guardianUpdatePending;
  const rotStatus = hasPendingRot ? `Rotation: ${formatCountdown(session.rotationUnlocksAt)}` : 'No rotation';
  const upgStatus = hasPendingUpg ? `Upgrade: ${formatCountdown(session.validatorUpgradeUnlocksAt)}` : 'No upgrade';
  const guardStatus = hasPendingGuard
    ? `Guardian→${session.pendingGuardian === ZERO_ADDRESS ? 'PurePQ(Sunset)' : session.pendingGuardian.slice(0, 10)}: ${formatCountdown(session.guardianUpdateUnlocksAt)}`
    : 'No guardian change';
  $('settings-timelocks').textContent = `${session.paused ? 'PAUSED' : 'Active'} · ${rotStatus} · ${upgStatus} · ${guardStatus}`;

  if (session.stateError || activeReadiness.status !== 'verified') {
    $('settings-timelocks').textContent = 'Current status unavailable.';
    $('settings-nonce').textContent = 'Unverified';
    $('settings-auth-epoch').textContent = 'Unverified';
  }
  $('settings-backup').textContent = policy.canDisplayDepositAddress
    ? getActiveChain().name + ' · ' + session.vaultAddress + ' · Keep this with your credentials.'
    : 'Available once the vault is verified.';
  // Disable security tx items when unverified
  const txLock = !policy.canExecuteSecurityTx;
  for (const id of [
    'btn-pause',
    'btn-sign-eip1271',
    'btn-invalidate-sigs',
    'btn-rotate',
    'btn-cancel-rotate',
    'btn-upgrade-validator',
    'btn-cancel-upgrade',
    'btn-guardian',
    'btn-cancel-guardian',
  ]) {
    $(id).classList.toggle('disabled', txLock);
    $<HTMLButtonElement>(id).disabled = txLock;
  }

  $('eip1271-label').textContent = txLock
    ? 'Sign Message / Digest (EIP-1271 · Locked — Preview Only)'
    : 'Sign Message / Digest (EIP-1271)';
  $('eip1271-desc').textContent = txLock
    ? 'Requires verified on-chain v2 contracts.'
    : `Produce a PQ EIP-1271 signature bound to authEpoch ${session.authEpoch}${isHybrid ? ' + 2-of-2 EIP-712' : ''}.`;

  $('invalidate-label').textContent = txLock
    ? 'Revoke All EIP-1271 Signatures (Locked — Preview Only)'
    : `Revoke All EIP-1271 Signatures (Epoch ${session.authEpoch} → ${session.authEpoch + 1n})`;
  $('invalidate-desc').textContent = txLock
    ? 'Requires verified on-chain v2 contracts.'
    : 'Invalidate prior EIP-1271 signatures, including while paused. Existing token allowances are unchanged.';

  $('pause-label').textContent = txLock
    ? 'Emergency Pause (Locked — Preview Only)'
    : session.paused
      ? 'Unpause Vault'
      : 'Emergency Pause';
  $('pause-desc').textContent = txLock
    ? 'Requires verified on-chain v2 contracts.'
    : session.paused
      ? 'Resume normal vault operations with a PQ-authorized UserOp.'
      : 'Freeze vault spending immediately with a PQ-authorized UserOp.';

  $('btn-cancel-rotate').style.display = !txLock && hasPendingRot ? 'flex' : 'none';
  if (txLock) {
    $('rotate-label').textContent = 'Rotate Identity (Locked — Preview Only)';
    $('rotate-desc').textContent = 'Requires verified on-chain v2 contracts.';
  } else if (hasPendingRot && session.rotationUnlocksAt <= nowSec) {
    $('rotate-label').textContent = 'Confirm Identity Rotation (Ready)';
    $('rotate-desc').textContent = 'Check the new commitment before confirming. ' + session.pendingIdCom;
  } else if (hasPendingRot) {
    $('rotate-label').textContent = `Identity Rotation Pending (${formatCountdown(session.rotationUnlocksAt)})`;
    $('rotate-desc').textContent = 'Proposed commitment ' + session.pendingIdCom + '. You can cancel below.';
  } else {
    $('rotate-label').textContent = 'Rotate Identity (48h Timelock)';
    $('rotate-desc').textContent = 'Replace your current signer credentials without moving funds.';
  }

  $('btn-cancel-upgrade').style.display = !txLock && hasPendingUpg ? 'flex' : 'none';
  if (txLock) {
    $('upgrade-label').textContent = 'Upgrade Validator (Locked — Preview Only)';
    $('upgrade-desc').textContent = 'Requires verified on-chain v2 contracts.';
  } else if (hasPendingUpg && session.validatorUpgradeUnlocksAt <= nowSec) {
    $('upgrade-label').textContent = 'Confirm Validator Upgrade (Ready)';
    $('upgrade-desc').textContent = 'Check validator ' + session.pendingValidator + ' and commitment ' + session.pendingValidatorIdCom + ' before confirming.';
  } else if (hasPendingUpg) {
    $('upgrade-label').textContent = `Validator Upgrade Pending (${formatCountdown(session.validatorUpgradeUnlocksAt)})`;
    $('upgrade-desc').textContent = 'Proposed validator ' + session.pendingValidator + ' and commitment ' + session.pendingValidatorIdCom + '. You can cancel below.';
  } else {
    $('upgrade-label').textContent = 'Upgrade Validator (48h Timelock)';
    $('upgrade-desc').textContent = 'Switch between SPHINCS⁻ C7, True-ZK STARK v2, or a custom IPqValidator.';
  }

  $('btn-cancel-guardian').style.display = !txLock && hasPendingGuard ? 'flex' : 'none';
  if (txLock) {
    $('guardian-label').textContent = '2-of-2 Guardian (Locked — Preview Only)';
    $('guardian-desc').textContent = 'Requires verified on-chain v2 contracts.';
  } else if (hasPendingGuard && session.guardianUpdateUnlocksAt <= nowSec) {
    const destLabel =
      session.pendingGuardian === ZERO_ADDRESS
        ? 'Pure Post-Quantum (Quantum Sunset)'
        : session.pendingGuardian;
    $('guardian-label').textContent = 'Confirm Guardian Update (Ready)';
    $('guardian-desc').textContent = `48h timelock elapsed. Finalize switch to ${destLabel}.`;
  } else if (hasPendingGuard) {
    $('guardian-label').textContent = `Guardian Update Pending (${formatCountdown(session.guardianUpdateUnlocksAt)})`;
    $('guardian-desc').textContent = 'Proposed guardian ' + session.pendingGuardian + '. You can cancel below.';
  } else {
    $('guardian-label').textContent = isHybrid
      ? 'Manage / Sunset 2-of-2 Guardian (48h Timelock)'
      : 'Enable 2-of-2 Guardian (48h Timelock)';
    $('guardian-desc').textContent = isHybrid
      ? 'Rotate ECDSA cosigner or schedule a 48h Quantum Sunset back to Pure PQ.'
      : 'Optionally add an ECDSA guardian through a compatible browser wallet.';
  }

  renderContractAddresses();
  renderEndpointForm();
}

function renderEndpointForm() {
  if (endpointFormChain === activeChainSlug) return;
  endpointFormChain = activeChainSlug;
  const ov = endpoints[activeChainSlug] || {};
  $<HTMLInputElement>('custom-rpc-input').value = ov.rpc || '';
  $<HTMLInputElement>('custom-bundler-input').value = ov.bundler || '';
  $<HTMLInputElement>('custom-paymaster-input').value = ov.paymaster || '';
  $<HTMLInputElement>('disable-paymaster').checked = Boolean(ov.disablePaymaster);
  $<HTMLInputElement>('custom-paymaster-input').disabled = Boolean(ov.disablePaymaster);
}

// ── ERC-4337 v0.7 UserOp Construction & Bundler RPC ────────

function packPair(hi: bigint, lo: bigint): Hex {
  return `0x${hi.toString(16).padStart(32, '0')}${lo.toString(16).padStart(32, '0')}` as Hex;
}

function dummySignatureForSession(s: VaultSession, hybrid: boolean = false): Hex {
  const ecSuffix = hybrid ? '22'.repeat(65) : '';
  if (s.scheme === 'pq-multisig') {
    const m = s.multisig?.threshold ?? 2;
    const signers = s.multisig?.sortedSigners ?? [
      (`0x${'11'.repeat(32)}`) as Hex,
      (`0x${'22'.repeat(32)}`) as Hex,
    ];
    const n = signers.length;
    const header = `${m.toString(16).padStart(2, '0')}${n.toString(16).padStart(2, '0')}`;
    const coms = signers.map((c) => c.slice(2)).join('');
    let idxs = '';
    for (let i = 0; i < m; i++) idxs += i.toString(16).padStart(2, '0');
    const sigs = '11'.repeat(m * 3704);
    return (`0x${header}${coms}${idxs}${sigs}${ecSuffix}`) as Hex;
  }
  if (s.scheme === 'sphincs-c7') return (`0x${'11'.repeat(3704)}${ecSuffix}`) as Hex;
  return (`0x${'11'.repeat(24968)}${ecSuffix}`) as Hex;
}

function requestAirGapSignature(
  requestObj: Record<string, unknown>,
  title: string,
  validate: (sig: Hex) => Promise<void>,
): Promise<Hex> {
  hideOverlay();
  return new Promise<Hex>((resolve, reject) => {
    if (airgapPending) {
      airgapPending.reject(new Error('Superseded by new air-gapped signing request.'));
    }
    airgapPending = { resolve, reject, validate };
    $('airgap-title').textContent = title;
    $<HTMLTextAreaElement>('airgap-req-out').value = JSON.stringify(requestObj, null, 2);
    $<HTMLTextAreaElement>('airgap-sig-input').value = '';
    $('airgap-modal-error').textContent = '';
    toggleDialog('modal-airgap', true);
  });
}

function buildFactoryFields(s: VaultSession): { factory?: Address; factoryData?: Hex; initCode: Hex } {
  if (s.deployed) return { initCode: '0x' };
  if (s.existingOnly) throw new Error('This import requires a deployed vault.');
  const isHybrid = s.initialGuardian !== ZERO_ADDRESS;
  const isDefault =
    s.initialValidator.toLowerCase() === V2_CONTRACTS.sphincsC7Validator.toLowerCase();
  const factoryData = isHybrid
    ? encodeFunctionData({
        abi: FACTORY_V2_ABI,
        functionName: 'createHybridAccount',
        args: [s.initialValidator, s.initialIdCom, s.initialGuardian, 0n],
      })
    : isDefault
      ? encodeFunctionData({
          abi: FACTORY_V2_ABI,
          functionName: 'createDefaultAccount',
          args: [s.initialIdCom, 0n],
        })
      : encodeFunctionData({
          abi: FACTORY_V2_ABI,
          functionName: 'createAccount',
          args: [s.initialValidator, s.initialIdCom, 0n],
        });
  return {
    factory: V2_CONTRACTS.factoryV2,
    factoryData,
    initCode: concat([V2_CONTRACTS.factoryV2, factoryData]),
  };
}

class BundlerRejection extends Error {}
// A status can help diagnose a failed request without proving the operation was dropped.
class BundlerNotice extends Error {
  constructor(message: string, readonly code: string) {
    super(message);
  }
}

async function bundlerRpc<T = any>(method: string, params: unknown[], signal?: AbortSignal): Promise<T> {
  if (needsEndpointReview()) throw new Error(endpointWarning);
  const timeout = AbortSignal.timeout(15_000);
  const res = await fetch(getBundlerUrl(), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method, params }),
    signal: signal ? AbortSignal.any([timeout, signal]) : timeout,
  });
  if (!res.ok) {
    if (method === 'eth_sendUserOperation') {
      const hint = res.status === 429 ? 'Rate limit reached.' :
        [401, 403].includes(res.status) ? 'Check provider access.' : 'Check the provider status.';
      throw new BundlerNotice(`Bundler HTTP ${res.status}. ${hint}`, `http:${res.status}`);
    }
    const body = await res.text().catch(() => '');
    throw new Error(`Bundler HTTP ${res.status} (${method}): ${body.slice(0, 140)}`);
  }
  const json = (await res.json()) as { result?: T; error?: { message?: string; code?: number; data?: unknown } };
  if (json.error) {
    // An internal error or "already known" response does not rule out prior inclusion.
    if (method === 'eth_sendUserOperation' && ![-32600, -32601, -32602].includes(json.error.code ?? 0)) {
      const code = json.error.code;
      if (typeof code === 'number' && Number.isInteger(code) && code >= -32599 && code <= -32500) {
        throw new BundlerNotice(`Bundler RPC ${code}. Check validation and sponsorship with the provider.`, `rpc:${code}`);
      }
      throw new Error('Ambiguous submission result.');
    }
    const detail = json.error.data ? ` (${JSON.stringify(json.error.data).slice(0, 140)})` : '';
    throw new BundlerRejection(`${json.error.message || 'Bundler RPC error'}${detail}`);
  }
  if (!('result' in json)) throw new Error('Missing RPC result for ' + method);
  return json.result as T;
}

async function paymasterRpc<T = any>(method: string, params: unknown[]): Promise<T> {
  const url = getPaymasterUrl();
  if (!url) throw new Error('No ERC-7677 paymaster URL configured.');
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method, params }),
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`Paymaster HTTP ${res.status} (${method}): ${body.slice(0, 140)}`);
  }
  const json = (await res.json()) as { result?: T; error?: { message?: string; code?: number; data?: unknown } };
  if (json.error) {
    const err = new Error(
      `Paymaster error (${method}): ${json.error.message || JSON.stringify(json.error)}`,
    ) as Error & { code?: number };
    err.code = json.error.code;
    throw err;
  }
  if (!('result' in json)) throw new Error('Missing RPC result for ' + method);
  return json.result as T;
}

async function requestPaymasterData(
  unpacked: Record<string, unknown>,
  chainId: number,
  phase: 'stub' | 'final',
  prior?: PaymasterSponsorship,
): Promise<PaymasterSponsorship> {
  const method = phase === 'stub' ? 'pm_getPaymasterStubData' : 'pm_getPaymasterData';
  try {
    const res = await paymasterRpc<Record<string, any>>(method, [
      unpacked,
      ENTRY_POINT_V07,
      toHex(chainId),
      {},
    ]);
    return parsePaymasterResponse(res, phase === 'final', prior);
  } catch (err: any) {
    if (err?.code === -32601) {
      const legacy = await paymasterRpc<Record<string, any>>('pm_sponsorUserOperation', [
        unpacked,
        ENTRY_POINT_V07,
      ]);
      // A legacy response may bind the gas limits. Re-request after estimation.
      return { ...parsePaymasterResponse(legacy, true, prior), isFinal: phase === 'final' };
    }
    throw err;
  }
}

async function estimateUserOpGas(callData: Hex, nonce?: bigint): Promise<FeeEstimate> {
  const gen = sessionGeneration;
  if (!session) throw new Error('Vault locked');
  const policy = currentPolicy();
  if (!policy.canSend) throw new Error(policy.blockReason);

  const client = getPublicClient();
  const cfg = getActiveChain();

  let maxFeePerGas = 100_000_000n;
  let maxPriorityFeePerGas = 10_000_000n;
  try {
    const fees = await client.estimateFeesPerGas();
    maxFeePerGas = ((fees.maxFeePerGas ?? 100_000_000n) * 13n) / 10n;
    maxPriorityFeePerGas = fees.maxPriorityFeePerGas ?? 10_000_000n;
  } catch {
    try {
      const gp = await client.getGasPrice();
      maxFeePerGas = (gp * 15n) / 10n;
      maxPriorityFeePerGas = gp > 1_000_000n ? gp : 1_000_000n;
    } catch {
      if (nonce !== undefined) throw new Error('Unable to read current network fees.');
    }
  }

  if (gen !== sessionGeneration) throw new Error('Network or vault changed.');
  const epNonce = nonce ?? await client.readContract({
    address: ENTRY_POINT_V07, abi: ENTRY_POINT_ABI, functionName: 'getNonce', args: [session.vaultAddress, 0n],
  });
  if (gen !== sessionGeneration) throw new Error('Network or vault changed.');
  if (maxPriorityFeePerGas > maxFeePerGas) maxPriorityFeePerGas = maxFeePerGas;

  const isHybrid = session.activeGuardian !== ZERO_ADDRESS;
  const { factory, factoryData } = buildFactoryFields(session);
  const unpacked: Record<string, unknown> = {
    sender: session.vaultAddress,
    nonce: toHex(epNonce),
    callData,
    callGasLimit: toHex(200_000n),
    verificationGasLimit: toHex(
      session.scheme === 'sphincs-c7'
        ? session.deployed ? (isHybrid ? 320_000n : 290_000n) : (isHybrid ? 2_500_000n : 2_400_000n)
        : session.scheme === 'pq-multisig'
          ? BigInt(session.multisig?.threshold ?? 2) * 140_000n + (session.deployed ? 200_000n : 2_350_000n)
          : session.deployed ? 4_500_000n : 6_500_000n,
    ),
    preVerificationGas: toHex(
      session.scheme === 'sphincs-c7'
        ? 125_000n
        : session.scheme === 'pq-multisig'
          ? BigInt(session.multisig?.threshold ?? 2) * 110_000n + 60_000n
          : 650_000n,
    ),
    maxFeePerGas: toHex(maxFeePerGas),
    maxPriorityFeePerGas: toHex(maxPriorityFeePerGas),
    signature: dummySignatureForSession(session, isHybrid),
  };
  if (factory && factoryData) {
    unpacked.factory = factory;
    unpacked.factoryData = factoryData;
  }

  const stubPaymaster = getPaymasterUrl()
    ? await requestPaymasterData(unpacked, cfg.id, 'stub') : undefined;
  if (gen !== sessionGeneration) throw new Error('Network or vault changed.');
  if (stubPaymaster) Object.assign(unpacked, sponsorshipFields(stubPaymaster));

  try {
    const est = await bundlerRpc<{
      callGasLimit: Hex;
      verificationGasLimit: Hex;
      preVerificationGas: Hex;
    }>('eth_estimateUserOperationGas', [unpacked, ENTRY_POINT_V07]);

    const callGasLimit = estimatedGas(est.callGasLimit, 120n);
    // Dummy proofs may stop early. Keep the configured scheme/deployment floor.
    const measured = estimatedGas(est.verificationGasLimit, 120n);
    const floor = BigInt(String(unpacked.verificationGasLimit));
    const verificationGasLimit = measured > floor ? measured : floor;
    const preVerificationGas = estimatedGas(est.preVerificationGas, 115n);
    const totalGas = callGasLimit + verificationGasLimit + preVerificationGas;
    return {
      callGasLimit,
      verificationGasLimit,
      preVerificationGas,
      maxFeePerGas,
      maxPriorityFeePerGas,
      totalEstimatedEthWei: totalGas * maxFeePerGas,
      source: 'bundler',
      paymaster: stubPaymaster,
    };
  } catch {
    if (gen !== sessionGeneration || !session) throw new Error('Network or vault changed.');
    // Calibrated fallback when bundler cannot simulate an unfunded counterfactual vault
  }

  const isSphincs = session.scheme === 'sphincs-c7';
  const isMultisig = session.scheme === 'pq-multisig';
  const callGasLimit = 180_000n;
  const verificationGasLimit = isSphincs
    ? session.deployed ? (isHybrid ? 300_000n : 270_000n) : (isHybrid ? 2_450_000n : 2_350_000n)
    : isMultisig
      ? BigInt(session.multisig?.threshold ?? 2) * 140_000n + (session.deployed ? 200_000n : 2_350_000n)
      : session.deployed ? 4_500_000n : 6_400_000n;
  const preVerificationGas = isSphincs
    ? cfg.id === 1 ? 90_000n : 125_000n
    : isMultisig
      ? BigInt(session.multisig?.threshold ?? 2) * 110_000n + 60_000n
      : 650_000n;
  const totalGas = callGasLimit + verificationGasLimit + preVerificationGas;

  return {
    callGasLimit,
    verificationGasLimit,
    preVerificationGas,
    maxFeePerGas,
    maxPriorityFeePerGas,
    totalEstimatedEthWei: totalGas * maxFeePerGas,
    source: 'fallback',
    paymaster: stubPaymaster,
  };
}

const OFFLINE_VALIDATOR_ABI = parseAbi([
  'function isValidCommitment(bytes32 commitment) view returns (bool)',
  'function verify(bytes32 commitment, bytes32 messageHash, uint256 zkNonce, uint256 chainId, bytes proofData) view returns (bool)',
  'function verifyEip1271(bytes32 commitment, address account, bytes32 digest, uint256 chainId, bytes proofData) view returns (bool)',
]);

function assertCurrent(gen: number) {
  if (gen !== sessionGeneration || !session) throw new SessionChangedError('Vault or network changed. Start again.');
}

// Proposals can change without advancing authEpoch. Compare the whole
// configuration the user reviewed, including pending targets and deadlines.
function signingConfiguration(s: VaultSession) {
  return [s.vaultAddress, s.authEpoch, s.activeValidator, s.idCom, s.activeGuardian, s.paused,
    s.pendingIdCom, s.rotationUnlocksAt, s.pendingValidator, s.pendingValidatorIdCom,
    s.validatorUpgradeUnlocksAt, s.guardianUpdatePending, s.pendingGuardian, s.guardianUpdateUnlocksAt].join('|');
}

async function syncForSignature(gen: number) {
  assertCurrent(gen);
  const reviewed = signingConfiguration(session!);
  await refreshVaultState();
  assertCurrent(gen);
  if (!currentPolicy().canSend) throw new Error(currentPolicy().blockReason);
  if (reviewed !== signingConfiguration(session!)) {
    throw new Error('Vault configuration changed. Review Settings before signing.');
  }
}

async function submitVaultUserOp(
  callData: Hex,
  actionTitle: string,
  options: { requiredEthValueWei?: bigint; allowWhilePaused?: boolean } = {},
) {
  if (signing) throw new Error('Another authorization is in progress.');
  if (session && pendingOps.has(pendingStorageKey(activeChainSlug, session.vaultAddress))) {
    throw new Error('An earlier UserOp is unresolved. Check confirmation before submitting another operation.');
  }
  signing = true;
  const gen = sessionGeneration;
  try {
    return await performVaultUserOp(callData, actionTitle, options, gen);
  } catch (error) {
    // A lock can finish during a wallet request, receipt read or post-revert refresh.
    assertCurrent(gen);
    throw error;
  } finally {
    signing = false;
  }
}

async function performVaultUserOp(
  callData: Hex,
  actionTitle: string,
  options: { requiredEthValueWei?: bigint; allowWhilePaused?: boolean },
  gen: number,
): Promise<{ txHash: Hex; userOpHash: Hex }> {
  if (!session) throw new Error('Vault is locked');
  const policy = currentPolicy();
  if (!policy.canSend) {
    throw new Error(policy.blockReason);
  }

  const client = getPublicClient();
  const cfg = getActiveChain();

  // Refresh live on-chain vault state immediately prior to signing (prevents stale zkNonce / authEpoch / guardian)
  showOverlay('Syncing On-Chain State', `Reading fresh nonce, authEpoch & guardian from ${cfg.name}...`);
  await syncForSignature(gen);
  if (session.zkNonce >= 1n << 64n) throw new Error('Current zkNonce exceeds the uint64 signer range.');
  const ethBal = assetBalances[0].balance;

  if (session.paused && !options.allowWhilePaused) {
    throw new Error('Vault is currently PAUSED on-chain. Unpause in Settings before submitting this action.');
  }

  showOverlay('Estimating UserOp Gas', `Querying ${cfg.name} RPC & ERC-4337 v0.7 bundler...`);
  const epNonce = await client.readContract({
    address: ENTRY_POINT_V07, abi: ENTRY_POINT_ABI, functionName: 'getNonce', args: [session.vaultAddress, 0n],
  });
  assertCurrent(gen);
  const sponsorUrl = getPaymasterUrl();
  const fee = await estimateUserOpGas(callData, epNonce);
  assertCurrent(gen);

  const { factory, factoryData, initCode } = buildFactoryFields(session);
  let activePaymaster = fee.paymaster;
  if (sponsorUrl !== getPaymasterUrl() || (!!sponsorUrl !== !!activePaymaster)) {
    throw new Error('Paymaster settings changed. Review sponsorship before retrying.');
  }
  if (activePaymaster && !activePaymaster.isFinal) {
    showOverlay('Requesting Paymaster Sponsorship', 'Waiting for final approval…');
    activePaymaster = await requestPaymasterData({
      sender: session.vaultAddress, nonce: toHex(epNonce), callData,
      callGasLimit: toHex(fee.callGasLimit), verificationGasLimit: toHex(fee.verificationGasLimit),
      preVerificationGas: toHex(fee.preVerificationGas), maxFeePerGas: toHex(fee.maxFeePerGas),
      maxPriorityFeePerGas: toHex(fee.maxPriorityFeePerGas),
      signature: dummySignatureForSession(session, session.activeGuardian !== ZERO_ADDRESS),
      ...(factory ? { factory, factoryData } : {}), ...sponsorshipFields(activePaymaster),
    }, cfg.id, 'final', activePaymaster);
    assertCurrent(gen);
  }

  if (activePaymaster) {
    // Sponsorship can bind exact limits. Use identical fields for hashing and submission.
    for (const key of ['callGasLimit', 'verificationGasLimit', 'preVerificationGas'] as const) {
      const limit = activePaymaster[key];
      if (limit === undefined) continue;
      if (limit === 0n) throw new Error('Paymaster returned an unusable gas limit.');
      fee[key] = limit;
    }
  }
  const requiredEthValue = options.requiredEthValueWei ?? 0n;
  const totalNeededEth = activePaymaster ? requiredEthValue : requiredEthValue + fee.totalEstimatedEthWei;
  if (ethBal < totalNeededEth) {
    throw new Error(
      `Insufficient ETH on ${cfg.name}: vault holds ${formatTrimmed(ethBal, 18, 6)} ETH, ` +
        `${activePaymaster ? 'transfer value' : 'value + estimated max fee'} requires ~${formatTrimmed(totalNeededEth, 18, 6)} ETH.`,
    );
  }

  const paymasterAndData: Hex = activePaymaster
    ? concat([
        activePaymaster.paymaster,
        packPair(activePaymaster.paymasterVerificationGasLimit, activePaymaster.paymasterPostOpGasLimit),
        activePaymaster.paymasterData,
      ])
    : '0x';

  const packedForHash = {
    sender: session.vaultAddress,
    nonce: epNonce,
    initCode,
    callData,
    accountGasLimits: packPair(fee.verificationGasLimit, fee.callGasLimit),
    preVerificationGas: fee.preVerificationGas,
    gasFees: packPair(fee.maxPriorityFeePerGas, fee.maxFeePerGas),
    paymasterAndData,
    signature: '0x' as Hex,
  };

  const userOpHash = await client.readContract({
    address: ENTRY_POINT_V07,
    abi: ENTRY_POINT_ABI,
    functionName: 'getUserOpHash',
    args: [packedForHash],
  });

  assertCurrent(gen);
  // Bind PQ signature to ZkAceAccountV2.pqUserOpMessage(address(this), guardian, authEpoch, userOpHash)
  const scopedPqMsg = computePqUserOpMessage(
    session.vaultAddress,
    session.activeGuardian,
    session.authEpoch,
    userOpHash,
  );

  let auth: { signature: Hex; byteLength: number; elapsedMs: number };
  if (session.watchOnly || session.scheme === 'pq-multisig') {
    const reqPayload: Record<string, unknown> = {
      schema: 'zkace-signing-request/2',
      kind: 'userop',
      chainId: cfg.id,
      vaultAddress: session.vaultAddress,
      guardian: session.activeGuardian,
      authEpoch: session.authEpoch.toString(),
      zkNonce: session.zkNonce.toString(),
      digest: userOpHash,
      summary: actionTitle,
      callData,
      maxFeePerGas: fee.maxFeePerGas.toString(),
      paymaster: activePaymaster?.paymaster,
      ...(session.multisig
        ? { multisig: { threshold: session.multisig.threshold, signers: session.multisig.sortedSigners } }
        : {}),
    };
    const activeSession = session;
    const offlineSig = await requestAirGapSignature(
      reqPayload,
      `Offline PQ Signature — ${actionTitle}`,
      async (sig) => {
        const bytes = (sig.length - 2) / 2;
        if (activeSession.scheme === 'pq-multisig' && activeSession.multisig) {
          const { threshold, sortedSigners } = activeSession.multisig;
          const expected = 2 + sortedSigners.length * 32 + threshold + threshold * 3704;
          if (bytes !== expected) {
            throw new Error(`Expected ${expected}-byte assembled ${threshold}-of-${sortedSigners.length} multisig signature (got ${bytes} B).`);
          }
          const valid = await client.readContract({
            address: activeSession.activeValidator, abi: OFFLINE_VALIDATOR_ABI, functionName: 'verify',
            args: [activeSession.idCom, scopedPqMsg, activeSession.zkNonce, BigInt(cfg.id), sig],
          });
          if (!valid) throw new Error('Multisig signature does not match this request.');
          return;
        }
        if (activeSession.scheme === 'sphincs-c7') {
          if (bytes !== 3704) throw new Error(`Expected 3,704-byte SPHINCS- C7 signature (got ${bytes} B).`);
          const check = await callWorker<{ valid: boolean }>('verifySphincsUserOp', {
            commitment: activeSession.idCom,
            chainId: String(cfg.id),
            zkNonce: activeSession.zkNonce.toString(),
            userOpHash: scopedPqMsg,
            signature: sig,
          });
          if (!check.valid) {
            throw new Error('Offline SPHINCS- C7 signature failed local WASM cryptographic verification for this vault/nonce/epoch.');
          }
        }
      },
    );
    auth = { signature: offlineSig, byteLength: (offlineSig.length - 2) / 2, elapsedMs: 0 };
  } else {
    showOverlay(
      session.scheme === 'sphincs-c7' ? 'Signing with SPHINCS⁻ C7' : 'Proving with True-ZK STARK v2',
      session.scheme === 'sphincs-c7'
        ? `Generating stateless NIST Cat-1 PQ Keccak-256 signature for ${actionTitle} in isolated Web Worker...`
        : `Generating 128-row CSPRNG-blinded Poseidon2 STARK proof for ${actionTitle} in isolated Web Worker...`,
    );
    auth = await callWorker<{ signature: Hex; byteLength: number; elapsedMs: number }>('authorize', {
      scheme: session.scheme,
      chainId: String(cfg.id),
      zkNonce: session.zkNonce.toString(),
      userOpHash: scopedPqMsg,
    });
  }

  assertCurrent(gen);
  let finalSignature: Hex = auth.signature;
  let finalByteLength = auth.byteLength;
  if (session.activeGuardian !== ZERO_ADDRESS) {
    showOverlay(
      '2-of-2 Guardian EIP-712 Cosignature',
      `Check the UserOp hash and counters independently before approving in your wallet (${session.activeGuardian.slice(0, 10)}...) for ${actionTitle}...`,
    );
    const typedData = buildHybridUserOpTypedData({
      chainId: cfg.id,
      vaultAddress: session.vaultAddress,
      userOpHash,
      zkNonce: session.zkNonce,
      authEpoch: session.authEpoch,
    });
    const ecSig = await signHybridTypedDataWithEip1193(typedData, session.activeGuardian, cfg.id);
    assertCurrent(gen);
    finalSignature = concat([auth.signature, ecSig]);
    finalByteLength = auth.byteLength + 65;
  }

  showOverlay(
    'Submitting to ERC-4337 v0.7 Bundler',
    `Signed (${finalByteLength.toLocaleString()} B in ${auth.elapsedMs}ms). Broadcasting UserOp...`,
  );

  const unpackedFinal: Record<string, unknown> = {
    sender: session.vaultAddress,
    nonce: toHex(epNonce),
    callData,
    callGasLimit: toHex(fee.callGasLimit),
    verificationGasLimit: toHex(fee.verificationGasLimit),
    preVerificationGas: toHex(fee.preVerificationGas),
    maxFeePerGas: toHex(fee.maxFeePerGas),
    maxPriorityFeePerGas: toHex(fee.maxPriorityFeePerGas),
    signature: finalSignature,
  };
  if (factory && factoryData) {
    unpackedFinal.factory = factory;
    unpackedFinal.factoryData = factoryData;
  }
  if (activePaymaster) {
    unpackedFinal.paymaster = activePaymaster.paymaster;
    unpackedFinal.paymasterData = activePaymaster.paymasterData;
    unpackedFinal.paymasterVerificationGasLimit = toHex(activePaymaster.paymasterVerificationGasLimit);
    unpackedFinal.paymasterPostOpGasLimit = toHex(activePaymaster.paymasterPostOpGasLimit);
  }

  assertCurrent(gen);
  // Preserve the identifier before dispatch. Reload can happen during the
  // POST or the first receipt read, long before polling times out.
  const persisted = savePendingOp(userOpHash);
  lastSubmissionCode = undefined;
  try {
    let submittedHash: Hex;
    try {
      submittedHash = await bundlerRpc<Hex>('eth_sendUserOperation', [unpackedFinal, ENTRY_POINT_V07]);
    } catch (error) {
      if (error instanceof BundlerRejection) throw error;
      lastSubmissionCode = error instanceof BundlerNotice ? error.code : 'ambiguous';
      const hint = error instanceof BundlerNotice ? ' ' + error.message : '';
      throw new PendingOperation(userOpHash, hint + ' No definitive acknowledgement. The bundler may already have this operation.');
    }
    assertCurrent(gen);
    if (typeof submittedHash !== 'string' || submittedHash.toLowerCase() !== userOpHash.toLowerCase()) {
      throw new PendingOperation(userOpHash, ' Bundler returned an unexpected hash.');
    }
    showOverlay('Awaiting On-Chain Confirmation', 'Bundler accepted UserOp ' + submittedHash + '.');
    const poll = new AbortController();
    receiptPoll = poll;
    $('btn-check-later').hidden = false;
    try {
      const result = await confirmOperation(submittedHash, async () => {
        assertCurrent(gen);
        return bundlerRpc('eth_getUserOperationReceipt', [submittedHash], poll.signal);
      }, 30, undefined, poll.signal, { entryPoint: ENTRY_POINT_V07, sender: session.vaultAddress });
      assertCurrent(gen);
      clearSavedPendingOp();
      return result;
    } finally {
      if (receiptPoll === poll) {
        receiptPoll = undefined;
        $('btn-check-later').hidden = true;
      }
    }
  } catch (err) {
    assertCurrent(gen);
    if (err instanceof BundlerRejection || err instanceof RevertedOperation) {
      clearSavedPendingOp();
      if (err instanceof RevertedOperation) await refreshVaultState();
    } else {
      showPending(userOpHash, persisted);
    }
    throw err;
  }
}

function pendingStorageKey(slug: ChainConfig['slug'], vaultAddress: Address): string {
  return `${PENDING_OP_STORAGE_PREFIX}${slug}:${vaultAddress.toLowerCase()}`;
}

function savePendingOp(hash: Hex): boolean {
  const key = pendingStorageKey(activeChainSlug, session!.vaultAddress);
  pendingOps.set(key, hash);
  try {
    sessionStorage.setItem(key, hash);
    return true;
  } catch {
    return false;
  }
}

function clearSavedPendingOp(slug = activeChainSlug) {
  if (!session) return;
  if (slug === activeChainSlug) lastSubmissionCode = undefined;
  const key = pendingStorageKey(slug, session.vaultAddress);
  pendingOps.delete(key);
  try {
    sessionStorage.removeItem(key);
  } catch {
    // Storage can be disabled even for a tab with an active vault.
  }
}

function restorePendingOp() {
  $('pending-operation').replaceChildren();
  if (!session) return;
  const key = pendingStorageKey(activeChainSlug, session.vaultAddress);
  let saved: string | null = null;
  try {
    saved = sessionStorage.getItem(key);
  } catch {
    // Fall back to this page's in-memory record.
  }
  const hash = pendingOps.get(key) ?? saved;
  if (!hash || !/^0x[0-9a-f]{64}$/i.test(hash)) return;
  pendingOps.set(key, hash as Hex);
  showPending(hash as Hex, saved === hash);
}

function showPending(hash: Hex, persisted: boolean) {
  const gen = sessionGeneration;
  const box = $('pending-operation');
  const dismiss = document.createElement('button');
  dismiss.className = 'btn btn-secondary btn-sm';
  dismiss.textContent = 'Forget after checking';
  dismiss.addEventListener('click', () => {
    if (gen !== sessionGeneration || signing || button.disabled) return;
    if (!window.confirm('Only forget this operation if you independently confirmed it was dropped. Forgetting does not cancel it. A retry can duplicate the action. Continue?')) return;
    clearSavedPendingOp();
    box.replaceChildren();
    $('send-inline-error').textContent = '';
  });
  const button = document.createElement('button');
  button.className = 'btn btn-secondary btn-sm';
  button.textContent = 'Check confirmation';
  button.addEventListener('click', async () => {
    if (signing || gen !== sessionGeneration) return;
    button.disabled = true;
    dismiss.disabled = true;
    try {
      await confirmOperation(hash, async () => {
        assertCurrent(gen);
        return bundlerRpc('eth_getUserOperationReceipt', [hash]);
      }, 1, undefined, undefined, { entryPoint: ENTRY_POINT_V07, sender: session?.vaultAddress });
      if (gen !== sessionGeneration) return;
      clearSavedPendingOp();
      box.replaceChildren();
      $('send-inline-error').textContent = '';
      showToast('success', 'UserOp confirmed on-chain. Review the updated vault before sending again.');
      await refreshVaultState();
    } catch (error) {
      if (error instanceof SessionChangedError || gen !== sessionGeneration) return;
      if (error instanceof RevertedOperation) {
        clearSavedPendingOp();
        box.replaceChildren();
        $('send-inline-error').textContent = '';
        showToast('error', error instanceof Error ? error.message : String(error));
        // On-chain revert still consumed zkNonce and gas during validateUserOp; sync UI state immediately.
        await refreshVaultState();
      } else {
        showToast('warn', error instanceof Error ? error.message : String(error));
      }
    } finally {
      button.disabled = false;
      dismiss.disabled = false;
    }
  });
  const retention = persisted ? 'Saved for this tab until lock.' : 'Storage unavailable. Copy the hash before reloading.';
  box.replaceChildren('Pending UserOp on ' + getActiveChain().name + ' ' + hash + '. ' + retention +
    ' Keep the hash before locking. Check before sending again. ', dismiss, button);
}

// ── Send Screen Logic ──────────────────────────────────────

function populateSendAssets() {
  const sel = $<HTMLSelectElement>('send-asset');
  const prev = sel.value;
  sel.textContent = '';
  for (const a of assetBalances) {
    const opt = document.createElement('option');
    opt.value = a.id;
    opt.disabled = Boolean(a.unavailable);
    opt.textContent = a.unavailable ? a.symbol + ' — balance unavailable' : currentPolicy().canSend
      ? `${a.symbol} — ${formatTrimmed(a.balance, a.decimals, a.decimals <= 6 ? 2 : 5)} available`
      : `${a.symbol} (Locked — Preview Only)`;
    sel.appendChild(opt);
  }
  if (prev && assetBalances.some((a) => a.id === prev)) {
    sel.value = prev;
  }
  updateSendAssetMeta();
}

function getSelectedSendAsset(): AssetBalance | undefined {
  const id = $<HTMLSelectElement>('send-asset').value;
  return assetBalances.find((a) => a.id === id) || assetBalances[0];
}

function updateSendAssetMeta() {
  const asset = getSelectedSendAsset();
  const cfg = getActiveChain();
  const isHybrid = session?.activeGuardian && session.activeGuardian !== ZERO_ADDRESS;
  $('fee-network').textContent = cfg.name;
  $('fee-scheme').textContent =
    (session?.scheme === 'pq-multisig'
      ? `${session.multisig?.threshold ?? 'M'}-of-${session.multisig?.sortedSigners.length ?? 'N'} PQ Multisig`
      : session?.scheme === 'stark-v2'
        ? 'True-ZK STARK v2'
        : 'SPHINCS⁻ C7') +
    (isHybrid ? ' + 2-of-2 ECDSA' : ' (Pure PQ)') +
    (session?.watchOnly ? ' · Air-Gapped' : '');
  if (!asset) return;
  $('send-available-label').textContent = currentPolicy().canSend
    ? `Available: ${formatTrimmed(asset.balance, asset.decimals, 6)} ${asset.symbol}`
    : 'Disabled (Preview Only)';
  updateSendUsdPreview();
}

function updateSendUsdPreview() {
  const asset = getSelectedSendAsset();
  const raw = $<HTMLInputElement>('send-amount').value.trim();
  const num = Number(raw);
  if (!asset || !raw || !Number.isFinite(num) || num <= 0 || asset.usdPrice <= 0) {
    $('send-usd-preview').textContent = '$0.00';
  } else {
    $('send-usd-preview').textContent = formatUsd(num * asset.usdPrice);
  }
}

function buildSendCallData(asset: AssetBalance, to: Address, amountWei: bigint): Hex {
  if (!asset.tokenAddress) {
    return encodeFunctionData({
      abi: ACCOUNT_V2_ABI,
      functionName: 'execute',
      args: [to, amountWei, '0x'],
    });
  }
  const transferData = encodeFunctionData({
    abi: ERC20_ABI,
    functionName: 'transfer',
    args: [to, amountWei],
  });
  return encodeFunctionData({
    abi: ACCOUNT_V2_ABI,
    functionName: 'execute',
    args: [asset.tokenAddress, 0n, transferData],
  });
}

function scheduleFeeEstimate() {
  ++estimateGeneration;
  lastFeeEstimate = null;
  if (estimateTimer) window.clearTimeout(estimateTimer);
  estimateTimer = window.setTimeout(runSendFeeEstimate, 350);
}

async function runSendFeeEstimate() {
  if (!session) return;
  const policy = currentPolicy();
  if (!policy.canSend) {
    renderSendReadiness();
    lastFeeEstimate = null;
    return;
  }

  const gen = sessionGeneration;
  const estimateId = ++estimateGeneration;

  let callData: Hex;
  if (sendMode === 'batch') {
    const rawBatch = $<HTMLTextAreaElement>('batch-json-input').value.trim();
    if (!rawBatch) {
      $('fee-estimate').textContent = 'Paste batch JSON calls';
      $('fee-source').textContent = '—';
      lastFeeEstimate = null;
      return;
    }
    try {
      const calls = parseBatchCallsJson(rawBatch, session.vaultAddress, getActiveChain().id);
      callData = encodeFunctionData({
        abi: ACCOUNT_V2_ABI,
        functionName: 'executeBatch',
        args: [calls],
      });
    } catch (err) {
      $('fee-estimate').textContent = err instanceof Error ? err.message : 'Invalid batch JSON';
      $('fee-source').textContent = '—';
      lastFeeEstimate = null;
      return;
    }
  } else if (sendMode === 'contract') {
    const targetRaw = $<HTMLInputElement>('exec-target').value.trim();
    const valRaw = $<HTMLInputElement>('exec-value').value.trim() || '0';
    const dataRaw = $<HTMLTextAreaElement>('exec-data').value.trim() || '0x';
    if (!isAddress(targetRaw) || !/^0x([0-9a-fA-F]{2})*$/.test(dataRaw)) {
      $('fee-estimate').textContent = 'Enter target & hex calldata';
      $('fee-source').textContent = '—';
      lastFeeEstimate = null;
      return;
    }
    let valWei: bigint;
    try {
      valWei = parseExactUnits(valRaw, 18);
      if (valWei < 0n) throw new Error('negative');
    } catch {
      $('fee-estimate').textContent = 'Invalid ETH value';
      lastFeeEstimate = null;
      return;
    }
    callData = encodeFunctionData({
      abi: ACCOUNT_V2_ABI,
      functionName: 'execute',
      args: [getAddress(targetRaw), valWei, dataRaw as Hex],
    });
  } else {
    const asset = getSelectedSendAsset();
    const toRaw = $<HTMLInputElement>('send-to').value.trim();
    const amtRaw = $<HTMLInputElement>('send-amount').value.trim();

    if (!asset || !isAddress(toRaw) || !amtRaw) {
      $('fee-estimate').textContent = 'Enter recipient & amount';
      $('fee-source').textContent = '—';
      lastFeeEstimate = null;
      return;
    }

    let amountWei: bigint;
    try {
      amountWei = parseExactUnits(amtRaw, asset.decimals);
      if (amountWei <= 0n) throw new Error('Amount must be positive');
    } catch {
      $('fee-estimate').textContent = 'Invalid amount';
      lastFeeEstimate = null;
      return;
    }
    callData = buildSendCallData(asset, getAddress(toRaw), amountWei);
  }

  $('fee-estimate').textContent = 'Estimating...';
  try {
    const est = await estimateUserOpGas(callData);
    if (gen !== sessionGeneration || estimateId !== estimateGeneration) return;
    lastFeeEstimate = est;
    const ethStr = formatTrimmed(est.totalEstimatedEthWei, 18, 6);
    const usdFee = Number(formatEther(est.totalEstimatedEthWei)) * (usdPrices.ethereum || 0);
    $('fee-estimate').textContent = est.paymaster
      ? est.paymaster.isFinal ? 'Paymaster quoted (check its terms)' : 'Sponsorship pending final approval'
      : usdFee > 0
        ? `~${ethStr} ETH (${formatUsd(usdFee)})`
        : `~${ethStr} ETH`;
    $('fee-source').textContent = est.paymaster
      ? 'Paymaster + ' + (est.source === 'bundler' ? 'bundler' : 'fallback estimate')
      : est.source === 'bundler'
        ? 'Live Bundler Estimate'
        : 'Calibrated v2 Fallback';
  } catch {
    if (gen !== sessionGeneration || estimateId !== estimateGeneration) return;
    $('fee-estimate').textContent = 'Unavailable';
    lastFeeEstimate = null;
    $('fee-source').textContent = getPaymasterUrl() ? 'Check RPC, bundler or sponsorship' : 'Check RPC or bundler';
  }
}

async function handleSendSubmit() {
  if (!session) return;
  const policy = currentPolicy();
  const errBox = $('send-inline-error');
  errBox.textContent = '';

  if (!policy.canSend) {
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = policy.blockReason;
    errBox.appendChild(d);
    return;
  }

  if (session.paused) {
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = 'Vault is currently PAUSED. Unpause in Settings before sending assets.';
    errBox.appendChild(d);
    return;
  }

  if (sendMode === 'batch') {
    const rawBatch = $<HTMLTextAreaElement>('batch-json-input').value.trim();
    let calls;
    try {
      calls = parseBatchCallsJson(rawBatch, session.vaultAddress, getActiveChain().id);
    } catch (err) {
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = err instanceof Error ? err.message : String(err);
      errBox.appendChild(d);
      return;
    }
    const totalValWei = calls.reduce((acc, c) => acc + c.value, 0n);
    try {
      const callData = encodeFunctionData({
        abi: ACCOUNT_V2_ABI,
        functionName: 'executeBatch',
        args: [calls],
      });
      const res = await submitVaultUserOp(callData, `Atomic Batch (${calls.length} calls)`, {
        requiredEthValueWei: totalValWei,
      });
      hideOverlay();
      $<HTMLTextAreaElement>('batch-json-input').value = '';
      const cfg = getActiveChain();
      showToast(
        'success',
        `Executed atomic batch (${calls.length} calls) via ZK-ACE v2 executeBatch.`,
        res.txHash ? { href: `${cfg.explorerUrl}/tx/${res.txHash}`, label: 'View Transaction ↗' } : undefined,
      );
      showScreen('dashboard');
      await refreshVaultState();
    } catch (err) {
      if (err instanceof SessionChangedError) return;
      hideOverlay();
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = err instanceof Error ? err.message : String(err);
      errBox.appendChild(d);
    }
    return;
  }

  if (sendMode === 'contract') {
    const targetRaw = $<HTMLInputElement>('exec-target').value.trim();
    const valRaw = $<HTMLInputElement>('exec-value').value.trim() || '0';
    const dataRaw = $<HTMLTextAreaElement>('exec-data').value.trim() || '0x';
    if (!isAddress(targetRaw)) {
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = 'Enter a valid target contract address (0x...).';
      errBox.appendChild(d);
      return;
    }
    if (!/^0x([0-9a-fA-F]{2})*$/.test(dataRaw)) {
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = 'Calldata must be even-length 0x-prefixed hex (or 0x).';
      errBox.appendChild(d);
      return;
    }
    let valWei: bigint;
    try {
      valWei = parseExactUnits(valRaw, 18);
      if (valWei < 0n) throw new Error('neg');
    } catch {
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = 'Enter a valid non-negative ETH value.';
      errBox.appendChild(d);
      return;
    }
    if (getAddress(targetRaw).toLowerCase() === session.vaultAddress.toLowerCase()) {
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = 'Self-calls to the vault address are blocked here. Use Settings for vault admin controls.';
      errBox.appendChild(d);
      return;
    }
    try {
      const callData = encodeFunctionData({
        abi: ACCOUNT_V2_ABI,
        functionName: 'execute',
        args: [getAddress(targetRaw), valWei, dataRaw as Hex],
      });
      const res = await submitVaultUserOp(callData, `Execute call on ${targetRaw.slice(0, 10)}...`, {
        requiredEthValueWei: valWei,
      });
      hideOverlay();
      $<HTMLInputElement>('exec-target').value = '';
      $<HTMLInputElement>('exec-value').value = '';
      $<HTMLTextAreaElement>('exec-data').value = '';
      const cfg = getActiveChain();
      showToast(
        'success',
        `Executed contract call on ${targetRaw.slice(0, 10)}... via ZK-ACE v2.`,
        res.txHash ? { href: `${cfg.explorerUrl}/tx/${res.txHash}`, label: 'View Transaction ↗' } : undefined,
      );
      showScreen('dashboard');
      await refreshVaultState();
    } catch (err) {
      if (err instanceof SessionChangedError) return;
      hideOverlay();
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = err instanceof Error ? err.message : String(err);
      errBox.appendChild(d);
    }
    return;
  }

  const asset = getSelectedSendAsset();
  const toRaw = $<HTMLInputElement>('send-to').value.trim();
  const amtRaw = $<HTMLInputElement>('send-amount').value.trim();

  if (!asset || asset.unavailable) {
    showToast('error', 'Asset balance unavailable. Refresh and try again.');
    return;
  }
  if (!isAddress(toRaw)) {
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = 'Enter a valid EVM recipient address (0x...).';
    errBox.appendChild(d);
    return;
  }

  let amountWei: bigint;
  try {
    amountWei = parseExactUnits(amtRaw, asset.decimals);
    if (amountWei <= 0n) throw new Error('zero');
  } catch {
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = `Enter a valid ${asset.symbol} amount (max ${asset.decimals} decimal places).`;
    errBox.appendChild(d);
    return;
  }

  if (amountWei > asset.balance) {
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = `Insufficient ${asset.symbol} balance. Available: ${formatTrimmed(asset.balance, asset.decimals, 6)} ${asset.symbol}.`;
    errBox.appendChild(d);
    return;
  }

  const ethAsset = assetBalances[0];
  const estGasEth = lastFeeEstimate?.paymaster ? 0n : (lastFeeEstimate?.totalEstimatedEthWei ?? 0n);
  if (!asset.tokenAddress && ethAsset && amountWei + estGasEth > ethAsset.balance) {
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = `Not enough ETH left to cover UserOp gas (~${formatTrimmed(estGasEth, 18, 6)} ETH). Click MAX to reserve gas.`;
    errBox.appendChild(d);
    return;
  }

  try {
    const callData = buildSendCallData(asset, getAddress(toRaw), amountWei);
    const res = await submitVaultUserOp(callData, `Send ${amtRaw} ${asset.symbol}`, {
      requiredEthValueWei: asset.tokenAddress ? 0n : amountWei,
    });
    hideOverlay();
    $<HTMLInputElement>('send-to').value = '';
    $<HTMLInputElement>('send-amount').value = '';
    const cfg = getActiveChain();
    showToast(
      'success',
      `Sent ${amtRaw} ${asset.symbol} via ZK-ACE v2.`,
      res.txHash ? { href: `${cfg.explorerUrl}/tx/${res.txHash}`, label: 'View Transaction ↗' } : undefined,
    );
    showScreen('dashboard');
    await refreshVaultState();
  } catch (err) {
    if (err instanceof SessionChangedError) return;
    hideOverlay();
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = err instanceof Error ? err.message : String(err);
    errBox.appendChild(d);
  }
}

// ── Unlock / Lock / Onboarding ─────────────────────────────

async function unlockWithMnemonic(
  mnemonic: string,
  preferredScheme: Scheme,
  initialGuardian: Address = ZERO_ADDRESS,
  deployedAddress?: Address,
  creating = false,
) {
  const normalized = mnemonic.trim().toLowerCase().replace(/\s+/g, ' ');
  if (!validateMnemonic(normalized, wordlist)) {
    throw new Error('Invalid English BIP-39 phrase. Check the words, order and checksum.');
  }
  const normalizedGuardian =
    initialGuardian && initialGuardian !== ZERO_ADDRESS ? getAddress(initialGuardian) : ZERO_ADDRESS;

  const gen = ++sessionGeneration;
  showOverlay(
    'Deriving Post-Quantum Keys',
    'Running PBKDF2-SHA512 (600,000 iterations) & building SPHINCS⁻ C7 Merkle tree inside Web Worker...',
  );

  try {
    const derived = await callWorker<{ sphincsCom: Hex; starkCom: Hex | null }>('unlock', {
      mnemonic: normalized,
      scheme: preferredScheme,
    });
    if (gen !== sessionGeneration) return;

    let scheme = preferredScheme;
    let idCom: Hex =
      scheme === 'sphincs-c7' ? derived.sphincsCom : (derived.starkCom as Hex);
    let initialValidator = validatorForScheme(scheme);
    let vaultAddress = deployedAddress ?? computeCounterfactualVaultAddress(
      initialValidator,
      idCom,
      0n,
      V2_CONTRACTS.factoryV2,
      normalizedGuardian,
    );

    // Recovery by phrase may need an alternate STARK address. Check on demand.
    if (!creating && !deployedAddress && scheme === 'sphincs-c7' && activeReadiness.status !== 'verified') {
      await runChainReadinessCheck(gen);
      if (gen !== sessionGeneration) return;
    }
    // Only query alternate deployed vault when active chain is already verified
    if (!creating && !deployedAddress && activeReadiness.status === 'verified' && activeReadiness.schemeVerified['stark-v2'] && scheme === 'sphincs-c7') {
      const client = getPublicClient();
      const primaryCode = await client.getCode({ address: vaultAddress }).catch(() => null);
      if (primaryCode !== null && (!primaryCode || primaryCode === '0x')) {
        try {
          const starkInfo = await callWorker<{ starkCom: Hex }>('computeStarkCommitment');
          const starkAddr = computeCounterfactualVaultAddress(
            V2_CONTRACTS.starkVerifierV2,
            starkInfo.starkCom,
            0n,
            V2_CONTRACTS.factoryV2,
            normalizedGuardian,
          );
          const starkCode = await client.getCode({ address: starkAddr }).catch(() => '0x');
          if (starkCode && starkCode !== '0x') {
            scheme = 'stark-v2';
            idCom = starkInfo.starkCom;
            initialValidator = V2_CONTRACTS.starkVerifierV2;
            vaultAddress = starkAddr;
            derived.starkCom = starkInfo.starkCom;
          }
        } catch {
          // non-fatal
        }
      }
    }

    if (gen !== sessionGeneration) return;

    session = {
      scheme,
      watchOnly: false,
      existingOnly: !!deployedAddress,
      initialIdCom: idCom,
      stateError: 'Checking vault identity…',
      initialValidator,
      activeValidator: initialValidator,
      initialGuardian: normalizedGuardian,
      activeGuardian: normalizedGuardian,
      sphincsCom: derived.sphincsCom,
      starkCom: derived.starkCom,
      idCom,
      vaultAddress,
      deployed: false,
      zkNonce: 0n,
      authEpoch: 0n,
      paused: false,
      pendingIdCom: ZERO_BYTES32,
      rotationUnlocksAt: 0n,
      pendingValidator: ZERO_ADDRESS,
      pendingValidatorIdCom: ZERO_BYTES32,
      validatorUpgradeUnlocksAt: 0n,
      pendingGuardian: ZERO_ADDRESS,
      guardianUpdatePending: false,
      guardianUpdateUnlocksAt: 0n,
    };

    hideOverlay();
    showScreen('dashboard');
    applyReadinessToUi();
    restorePendingOp();
    resetIdleTimer();
    startVaultRefresh();
    await Promise.all([fetchUsdPrices(), refreshVaultState()]);

  } catch (err) {
    hideOverlay();
    throw err;
  }
}

async function retireWorker() {
  const closingWorker = worker;
  if (closingWorker) {
    for (const entry of workerPending.values()) entry.reject(new Error('Vault locked.'));
    workerPending.clear();
    try {
      await callWorker('lock');
    } catch {
      // Even when cleanup fails, retire the old worker and its WASM instance.
    } finally {
      if (worker === closingWorker) {
        closingWorker.terminate();
        worker = null;
      }
    }
  }
}

async function openWatchOnlyVault(params: {
  scheme: 'sphincs-c7' | 'pq-multisig';
  idCom: Hex;
  guardian: Address;
  multisig?: { threshold: number; sortedSigners: Hex[] };
}) {
  const gen = ++sessionGeneration;
  await retireWorker();
  if (gen !== sessionGeneration) return;

  const initialValidator = validatorForScheme(params.scheme);
  const deployedAddress = recoveryAddress($<HTMLInputElement>('watch-address').value);
  const vaultAddress = deployedAddress ?? computeCounterfactualVaultAddress(
    initialValidator,
    params.idCom,
    0n,
    V2_CONTRACTS.factoryV2,
    params.guardian,
  );

  session = {
    scheme: params.scheme,
    watchOnly: true,
    existingOnly: !!deployedAddress,
    initialIdCom: params.idCom,
    stateError: 'Checking vault identity…',
    multisig: params.multisig,
    initialValidator,
    activeValidator: initialValidator,
    initialGuardian: params.guardian,
    activeGuardian: params.guardian,
    sphincsCom: params.idCom,
    starkCom: null,
    idCom: params.idCom,
    vaultAddress,
    deployed: false,
    zkNonce: 0n,
    authEpoch: 0n,
    paused: false,
    pendingIdCom: ZERO_BYTES32,
    rotationUnlocksAt: 0n,
    pendingValidator: ZERO_ADDRESS,
    pendingValidatorIdCom: ZERO_BYTES32,
    validatorUpgradeUnlocksAt: 0n,
    pendingGuardian: ZERO_ADDRESS,
    guardianUpdatePending: false,
    guardianUpdateUnlocksAt: 0n,
  };

  showScreen('dashboard');
  applyReadinessToUi();
  restorePendingOp();
  resetIdleTimer();
  startVaultRefresh();
  await Promise.all([fetchUsdPrices(), refreshVaultState()]);
}

function startVaultRefresh() {
  if (refreshInterval) window.clearInterval(refreshInterval);
  refreshInterval = window.setInterval(() => {
    if (session && !signing && activeReadiness.status !== 'checking' && !document.querySelector('.modal-backdrop.active, .proof-overlay.active, input:focus, textarea:focus, select:focus')) void refreshVaultState();
  }, 30_000);
}

async function lockVault(notice?: string) {
  receiptPoll?.abort();
  for (const chain of Object.values(CHAINS)) clearSavedPendingOp(chain.slug);
  sessionGeneration++;
  ++readinessGeneration;
  clearLookup();
  $<HTMLDetailsElement>('support').open = false;
  qrGeneration++;
  $('pending-operation').replaceChildren();
  $('send-inline-error').textContent = '';
  $('global-toast').replaceChildren();
  endpointFormChain = undefined;
  hideOverlay();
  document.querySelectorAll('.modal-backdrop').forEach(el => toggleDialog(el.id, false));
  for (const id of ['import-address', 'watch-address', 'rotate-commitments', 'send-to', 'send-amount',
    'exec-value', 'exec-target', 'exec-data', 'import-guardian', 'watch-guardian-input']) {
    $<HTMLInputElement>(id).value = '';
  }
  session = null;
  localNodeConfirmed = false;
  activeReadiness = offlinePreview(getActiveChain().id);
  selectedRead = undefined;
  pendingCreateMnemonic = null;
  assetBalances = [];
  lastFeeEstimate = null;
  if (refreshInterval) {
    window.clearInterval(refreshInterval);
    refreshInterval = null;
  }
  if (idleLockTimer) {
    window.clearTimeout(idleLockTimer);
    idleLockTimer = null;
  }
  if (clipboardClearTimer) {
    window.clearTimeout(clipboardClearTimer);
    clipboardClearTimer = null;
  }
  $('mnemonic-display').textContent = '';
  $('qr-display').textContent = '';
  $('settings-backup').textContent = '';
  $('rotate-backup').textContent = '';
  $('guardian-backup').textContent = '';
  $('vault-addr-display').textContent = 'Locked';
  $('receive-addr').textContent = 'Locked';
  $<HTMLTextAreaElement>('import-mnemonic').value = '';
  $<HTMLTextAreaElement>('rotate-mnemonic-input').value = '';
  $<HTMLTextAreaElement>('eip1271-input').value = '';
  $<HTMLTextAreaElement>('eip1271-sig-out').value = '';
  $<HTMLInputElement>('eip1271-digest-out').value = '';
  $('eip1271-result-wrap').style.display = 'none';
  toggleDialog('modal-eip1271', false);
  $<HTMLInputElement>('watch-idcom-input').value = '';
  $<HTMLTextAreaElement>('watch-ms-signers').value = '';
  $<HTMLTextAreaElement>('batch-json-input').value = '';
  $<HTMLTextAreaElement>('airgap-req-out').value = '';
  $<HTMLTextAreaElement>('airgap-sig-input').value = '';
  toggleDialog('modal-airgap', false);
  if (airgapPending) {
    airgapPending.reject(new Error('Vault locked.'));
    airgapPending = null;
  }
  await retireWorker();
  showScreen('onboard');
  applyReadinessToUi();
  showToast('info', notice || 'Vault locked. Clear any recovery words from your clipboard.');
}

// ── Security Actions (Pause, Revoke, Rotate, Upgrade) ──────

async function handlePauseToggle() {
  if (!session) return;
  const policy = currentPolicy();
  if (!policy.canExecuteSecurityTx) {
    showToast('error', policy.blockReason);
    return;
  }
  const targetPaused = !session.paused;
  try {
    const callData = encodeFunctionData({
      abi: ACCOUNT_V2_ABI,
      functionName: 'setPaused',
      args: [targetPaused],
    });
    const res = await submitVaultUserOp(callData, targetPaused ? 'Emergency Pause' : 'Unpause Vault', {
      allowWhilePaused: true,
    });
    hideOverlay();
    showToast(
      'success',
      targetPaused ? 'Vault paused on-chain.' : 'Vault unpaused on-chain.',
      res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
    );
    await refreshVaultState();
  } catch (err) {
    if (err instanceof SessionChangedError) return;
    hideOverlay();
    showToast('error', err instanceof Error ? err.message : String(err));
  }
}

async function handleSignEip1271Click() {
  if (!session) return;
  const policy = currentPolicy();
  if (!policy.canExecuteSecurityTx) {
    showToast('error', policy.blockReason);
    return;
  }
  $('eip1271-modal-error').textContent = '';
  clearSignatureResult();
  toggleDialog('modal-eip1271', true);
}

function clearSignatureResult() {
  $('eip1271-result-wrap').style.display = 'none';
  $<HTMLTextAreaElement>('eip1271-sig-out').value = '';
  $<HTMLInputElement>('eip1271-digest-out').value = '';
}

async function handleSignEip1271Submit() {
  if (!session) return;
  const policy = currentPolicy();
  const errEl = $('eip1271-modal-error');
  errEl.textContent = '';

  if (!policy.canExecuteSecurityTx) {
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = policy.blockReason;
    errEl.appendChild(d);
    return;
  }

  if (signing) return;
  clearSignatureResult();
  const gen = sessionGeneration;
  const raw = $<HTMLTextAreaElement>('eip1271-input').value;
  const mode = $<HTMLSelectElement>('eip1271-mode').value;
  if (!raw) {
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = 'Enter a message to hash (EIP-191) or a 32-byte 0x-prefixed hex digest.';
    errEl.appendChild(d);
    return;
  }

  const client = getPublicClient();
  const cfg = getActiveChain();

  try {
    signing = true;
    showOverlay('Syncing EIP-1271 State', `Reading fresh guardian, authEpoch & pause state on ${cfg.name}...`);
    await syncForSignature(gen);
    const isDeployedNow = session.deployed;

    if (session.paused) {
      throw new Error('Vault is PAUSED on-chain: ZkAceAccountV2.isValidSignature rejects all signatures while paused.');
    }

    if (mode === 'digest' && !/^0x[0-9a-fA-F]{64}$/.test(raw)) throw new Error('Enter an exact 32-byte digest.');
    const digest: Hex = mode !== 'text' && /^0x[0-9a-fA-F]{64}$/.test(raw) ? (raw as Hex) : hashMessage(raw);
    const scopedDigest = computePqEip1271Message(session.activeGuardian, session.authEpoch, digest);

    let res: { signature: Hex; byteLength: number; elapsedMs: number };
    if (session.watchOnly || session.scheme === 'pq-multisig') {
      const reqPayload: Record<string, unknown> = {
        schema: 'zkace-signing-request/2',
        kind: 'eip1271',
        chainId: cfg.id,
        vaultAddress: session.vaultAddress,
        guardian: session.activeGuardian,
        authEpoch: session.authEpoch.toString(),
        digest,
        summary: `EIP-1271 signature (${raw.slice(0, 64)})`,
        ...(session.multisig
          ? { multisig: { threshold: session.multisig.threshold, signers: session.multisig.sortedSigners } }
          : {}),
      };
      const activeSession = session;
      const offlineSig = await requestAirGapSignature(
        reqPayload,
        'Offline PQ EIP-1271 Signature',
        async (sig) => {
          const bytes = (sig.length - 2) / 2;
          if (activeSession.scheme === 'pq-multisig' && activeSession.multisig) {
            const { threshold, sortedSigners } = activeSession.multisig;
            const expected = 2 + sortedSigners.length * 32 + threshold + threshold * 3704;
            if (bytes !== expected) {
              throw new Error(`Expected ${expected}-byte assembled ${threshold}-of-${sortedSigners.length} multisig signature (got ${bytes} B).`);
            }
            return;
          }
          if (activeSession.scheme === 'sphincs-c7' && bytes !== 3704) {
            throw new Error(`Expected 3,704-byte SPHINCS- C7 signature (got ${bytes} B).`);
          }
        },
      );
      res = { signature: offlineSig, byteLength: (offlineSig.length - 2) / 2, elapsedMs: 0 };
    } else {
      showOverlay(
        session.scheme === 'sphincs-c7' ? 'Signing EIP-1271 (SPHINCS⁻ C7)' : 'Proving EIP-1271 (STARK v2)',
        `Signing digest bound to authEpoch ${session.authEpoch} inside isolated Web Worker...`,
      );
      res = await callWorker<{ signature: Hex; byteLength: number; elapsedMs: number }>('signEip1271', {
        scheme: session.scheme,
        chainId: String(cfg.id),
        account: session.vaultAddress,
        scopedDigest,
      });
    }

    assertCurrent(gen);
    let finalSig: Hex = res.signature;
    let totalBytes = res.byteLength;
    if (session.activeGuardian !== ZERO_ADDRESS) {
      showOverlay(
        '2-of-2 Guardian EIP-712 Cosignature',
        `Confirm EIP-712 HybridEip1271 on your wallet (${session.activeGuardian.slice(0, 10)}...)...`,
      );
      const td = buildHybridEip1271TypedData({
        chainId: cfg.id,
        vaultAddress: session.vaultAddress,
        hash: digest,
        authEpoch: session.authEpoch,
      });
      const ecSig = await signHybridTypedDataWithEip1193(td, session.activeGuardian, cfg.id);
      finalSig = concat([res.signature, ecSig]);
      totalBytes = res.byteLength + 65;
    }

    assertCurrent(gen);
    let verifySummary = `Signed (${totalBytes.toLocaleString()} B in ${res.elapsedMs}ms · authEpoch ${session.authEpoch}). Counterfactual vault — deploys on first UserOp.`;
    let verifyClass = 'alert alert-info';
    if (isDeployedNow) {
      showOverlay('Verifying On-Chain (EIP-1271)', 'Calling ZkAceAccountV2.isValidSignature(digest, sig) read-only...');
      const magic = await client.readContract({
        address: session.vaultAddress,
        abi: ACCOUNT_V2_ABI,
        functionName: 'isValidSignature',
        args: [digest, finalSig],
      });
      if (magic.toLowerCase() === '0x1626ba7e') {
        verifySummary = `On-chain isValidSignature VERIFIED (0x1626ba7e · ${totalBytes.toLocaleString()} B · ${res.elapsedMs}ms · authEpoch ${session.authEpoch}).`;
        verifyClass = 'alert alert-success';
      } else {
        throw new Error('On-chain EIP-1271 verification failed. Check the current signer configuration.');
      }
    } else if (session.watchOnly) {
      const valid = await client.readContract({
        address: session.activeValidator, abi: OFFLINE_VALIDATOR_ABI, functionName: 'verifyEip1271',
        args: [session.idCom, session.vaultAddress, scopedDigest, BigInt(cfg.id), res.signature],
      });
      if (!valid) throw new Error('The offline signature does not match this digest.');
    }
    assertCurrent(gen);
    if ($<HTMLTextAreaElement>('eip1271-input').value !== raw || $<HTMLSelectElement>('eip1271-mode').value !== mode) throw new Error('Message changed. Sign again.');
    hideOverlay();
    const statusEl = $('eip1271-verify-status');
    statusEl.className = verifyClass;
    statusEl.textContent = verifySummary;
    $<HTMLInputElement>('eip1271-digest-out').value = digest;
    $<HTMLTextAreaElement>('eip1271-sig-out').value = finalSig;
    $('eip1271-result-wrap').style.display = 'block';
  } catch (err) {
    if (gen !== sessionGeneration) return;
    hideOverlay();
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = err instanceof Error ? err.message : String(err);
    errEl.appendChild(d);
  } finally {
    signing = false;
  }
}

async function handleInvalidateSignatures() {
  if (!session) return;
  const policy = currentPolicy();
  if (!policy.canExecuteSecurityTx) {
    showToast('error', policy.blockReason);
    return;
  }
  try {
    const callData = encodeFunctionData({
      abi: ACCOUNT_V2_ABI,
      functionName: 'invalidateSignatures',
    });
    const res = await submitVaultUserOp(callData, 'Revoke All EIP-1271 Signatures (Bump authEpoch)', {
      allowWhilePaused: true,
    });
    hideOverlay();
    showToast(
      'success',
      'authEpoch incremented on-chain! All prior EIP-1271 signatures and pre-signed UserOps are now permanently invalidated.',
      res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
    );
    await refreshVaultState();
  } catch (err) {
    if (err instanceof SessionChangedError) return;
    hideOverlay();
    showToast('error', err instanceof Error ? err.message : String(err));
  }
}

async function handleRotateClick() {
  if (!session) return;
  const policy = currentPolicy();
  if (!policy.canExecuteSecurityTx) {
    showToast('error', policy.blockReason);
    return;
  }
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const hasPending = session.pendingIdCom !== ZERO_BYTES32;

  if (hasPending && session.rotationUnlocksAt <= nowSec) {
    try {
      const callData = encodeFunctionData({
        abi: ACCOUNT_V2_ABI,
        functionName: 'confirmIdentityRotation',
      });
      const res = await submitVaultUserOp(callData, 'Confirm Identity Rotation');
      hideOverlay();
      showToast(
        'success',
        'Rotation confirmed. Lock and import the original address with your new credentials on this network.',
        res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
      );
      await refreshVaultState();
    } catch (err) {
      if (err instanceof SessionChangedError) return;
      hideOverlay();
      showToast('error', err instanceof Error ? err.message : String(err));
    }
    return;
  }

  if (hasPending) {
    showToast('warn', `Identity rotation timelock still active (${formatCountdown(session.rotationUnlocksAt)}).`);
    return;
  }

  $<HTMLTextAreaElement>('rotate-mnemonic-input').value = '';
  $<HTMLInputElement>('chk-rotate-saved').checked = false;
  $('btn-rotate-copy').style.display = 'none';
  $('rotate-backup').textContent = getActiveChain().name + ' · ' + session.vaultAddress;
  $('rotate-online').hidden = session.watchOnly;
  $('rotate-offline').hidden = !session.watchOnly;
  $('rotate-threshold-wrap').hidden = !session.multisig;
  $<HTMLInputElement>('rotate-threshold').value = String(session.multisig?.threshold ?? 1);
  $<HTMLTextAreaElement>('rotate-commitments').value = '';
  $('rotate-commitments-label').textContent = session.multisig
    ? 'New public signer commitments (one per line)' : 'New public SPHINCS commitment';
  $('rotate-modal-error').textContent = '';
  toggleDialog('modal-rotate', true);
}

async function handleCancelRotation() {
  if (!session) return;
  const policy = currentPolicy();
  if (!policy.canExecuteSecurityTx) {
    showToast('error', policy.blockReason);
    return;
  }
  try {
    const callData = encodeFunctionData({
      abi: ACCOUNT_V2_ABI,
      functionName: 'cancelIdentityRotation',
    });
    const res = await submitVaultUserOp(callData, 'Cancel Identity Rotation', { allowWhilePaused: true });
    hideOverlay();
    showToast(
      'success',
      'Pending identity rotation cancelled.',
      res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
    );
    await refreshVaultState();
  } catch (err) {
    if (err instanceof SessionChangedError) return;
    hideOverlay();
    showToast('error', err instanceof Error ? err.message : String(err));
  }
}

async function handleUpgradeClick() {
  if (!session) return;
  const policy = currentPolicy();
  if (!policy.canExecuteSecurityTx) {
    showToast('error', policy.blockReason);
    return;
  }
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const hasPending = session.pendingValidator !== ZERO_ADDRESS;

  if (hasPending && session.validatorUpgradeUnlocksAt <= nowSec) {
    try {
      const callData = encodeFunctionData({
        abi: ACCOUNT_V2_ABI,
        functionName: 'confirmValidatorUpgrade',
      });
      const res = await submitVaultUserOp(callData, 'Confirm Validator Upgrade');
      hideOverlay();
      showToast(
        'success',
        'Validator upgrade confirmed on-chain!',
        res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
      );
      await refreshVaultState();
    } catch (err) {
      if (err instanceof SessionChangedError) return;
      hideOverlay();
      showToast('error', err instanceof Error ? err.message : String(err));
    }
    return;
  }

  if (hasPending) {
    showToast('warn', `Validator upgrade timelock still active (${formatCountdown(session.validatorUpgradeUnlocksAt)}).`);
    return;
  }

  const preset = $<HTMLSelectElement>('upgrade-preset');
  preset.value = session.scheme === 'sphincs-c7' ? 'stark-v2' : 'sphincs-c7';
  $<HTMLInputElement>('upgrade-custom-addr').value = '';
  $<HTMLInputElement>('upgrade-custom-com').value = '';
  updateUpgradeModalFields();
  $('upgrade-modal-error').textContent = '';
  toggleDialog('modal-upgrade', true);
}

async function handleCancelUpgrade() {
  if (!session) return;
  const policy = currentPolicy();
  if (!policy.canExecuteSecurityTx) {
    showToast('error', policy.blockReason);
    return;
  }
  try {
    const callData = encodeFunctionData({
      abi: ACCOUNT_V2_ABI,
      functionName: 'cancelValidatorUpgrade',
    });
    const res = await submitVaultUserOp(callData, 'Cancel Validator Upgrade', { allowWhilePaused: true });
    hideOverlay();
    showToast(
      'success',
      'Pending validator upgrade cancelled.',
      res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
    );
    await refreshVaultState();
  } catch (err) {
    if (err instanceof SessionChangedError) return;
    hideOverlay();
    showToast('error', err instanceof Error ? err.message : String(err));
  }
}

function updateUpgradeModalFields() {
  const mode = $<HTMLSelectElement>('upgrade-preset').value;
  const isCustom = mode === 'custom';
  const manual = isCustom || mode === 'pq-multisig' || session?.watchOnly === true;
  $('upgrade-manual-note').hidden = !manual;
  $('upgrade-custom-addr-wrap').style.display = isCustom ? 'block' : 'none';
  $('upgrade-custom-com-wrap').style.display = manual ? 'block' : 'none';
  $('upgrade-auto-note').style.display = manual ? 'none' : 'block';
}

function updateGuardianModalFields() {
  const action = $<HTMLSelectElement>('guardian-action-select').value;
  const isSunset = action === 'sunset';
  $('guardian-addr-wrap').style.display = isSunset ? 'none' : 'block';
  $('guardian-sunset-note').style.display = isSunset ? 'block' : 'none';
}

async function handleGuardianClick() {
  if (!session) return;
  const policy = currentPolicy();
  if (!policy.canExecuteSecurityTx) {
    showToast('error', policy.blockReason);
    return;
  }
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  if (session.guardianUpdatePending && session.guardianUpdateUnlocksAt <= nowSec) {
    try {
      const callData = encodeFunctionData({
        abi: ACCOUNT_V2_ABI,
        functionName: 'confirmGuardianUpdate',
      });
      const res = await submitVaultUserOp(callData, 'Confirm Guardian Update');
      hideOverlay();
      showToast(
        'success',
        '2-of-2 Guardian update confirmed on-chain!',
        res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
      );
      await refreshVaultState();
    } catch (err) {
      if (err instanceof SessionChangedError) return;
      hideOverlay();
      showToast('error', err instanceof Error ? err.message : String(err));
    }
    return;
  }
  if (session.guardianUpdatePending) {
    showToast('warn', `Guardian update timelock still active (${formatCountdown(session.guardianUpdateUnlocksAt)}).`);
    return;
  }
  $('guardian-backup').textContent = getActiveChain().name + ' · ' + session.vaultAddress;
  $<HTMLSelectElement>('guardian-action-select').value =
    session.activeGuardian !== ZERO_ADDRESS ? 'sunset' : 'set';
  $<HTMLInputElement>('guardian-new-addr').value = '';
  $('guardian-modal-error').textContent = '';
  updateGuardianModalFields();
  toggleDialog('modal-guardian', true);
}

async function handleCancelGuardian() {
  if (!session) return;
  const policy = currentPolicy();
  if (!policy.canExecuteSecurityTx) {
    showToast('error', policy.blockReason);
    return;
  }
  try {
    const callData = encodeFunctionData({
      abi: ACCOUNT_V2_ABI,
      functionName: 'cancelGuardianUpdate',
    });
    const res = await submitVaultUserOp(callData, 'Cancel Guardian Update', { allowWhilePaused: true });
    hideOverlay();
    showToast(
      'success',
      'Pending guardian update cancelled.',
      res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
    );
    await refreshVaultState();
  } catch (err) {
    if (err instanceof SessionChangedError) return;
    hideOverlay();
    showToast('error', err instanceof Error ? err.message : String(err));
  }
}

// ── Event Wiring ───────────────────────────────────────────

function copyText(text: string, btn: HTMLElement) {
  if (!navigator.clipboard) return showToast('error', 'Clipboard unavailable. Copy manually.');
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = 'Copied!';
    window.setTimeout(() => {
      btn.textContent = orig;
    }, 1500);
  }).catch(() => showToast('error', 'Could not copy. Select and copy manually.'));
}

function copySensitiveText(text: string, btn: HTMLElement) {
  if (!navigator.clipboard) return showToast('error', 'Clipboard unavailable. Copy manually.');
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = 'Copied. Clear clipboard after use.';
    window.setTimeout(() => {
      btn.textContent = orig;
    }, 2500);
    if (clipboardClearTimer) window.clearTimeout(clipboardClearTimer);
    const gen = sessionGeneration;
    clipboardClearTimer = window.setTimeout(async () => {
      clipboardClearTimer = null;
      // Never trigger a delayed permission prompt or clear a later copy.
      try {
        const permission = await navigator.permissions.query({ name: 'clipboard-read' as PermissionName });
        if (permission.state === 'granted' && gen === sessionGeneration && document.hasFocus() &&
            await navigator.clipboard.readText() === text && gen === sessionGeneration) {
          await navigator.clipboard.writeText('');
        }
      } catch { /* Clipboard cleanup is best effort only. */ }
    }, CLIPBOARD_CLEAR_MS);
  }).catch(() => showToast('error', 'Could not copy. Write the words down offline.'));
}

function clearLookup() {
  lastSubmissionCode = undefined;
  $<HTMLInputElement>('lookup-hash').value = '';
  $('lookup-status').textContent = '';
  $<HTMLTextAreaElement>('support-json').value = '';
  ++lookupRevision;
  $<HTMLButtonElement>('lookup-operation').disabled = false;
}

let lookupRevision = 0;
function wirePreview() {
  const verify = $<HTMLButtonElement>('trial-verify');
  verify.addEventListener('click', async () => {
    verify.disabled = true;
    $('trial-result').textContent = 'Checking the public vector locally…';
    try {
      $('trial-result').textContent = await verifyExample(data => callWorker('verifySphincsUserOp', data));
    } catch {
      $('trial-result').textContent = 'Unable to verify the example. Check worker and WebAssembly support, reload the preview and retry.';
    } finally {
      verify.disabled = false;
    }
  });
  $('trial-scenario').addEventListener('change', () => { $('trial-receipt').textContent = ''; });
  $('trial-check').addEventListener('click', async () => {
    $('trial-receipt').textContent = await receiptExample($<HTMLSelectElement>('trial-scenario').value);
  });
  $('open-support').addEventListener('click', () => {
    $<HTMLDetailsElement>('support').open = true;
    $('custom-rpc-input').focus();
  });
  $('disable-paymaster').addEventListener('change', () => {
    $<HTMLInputElement>('custom-paymaster-input').disabled = $<HTMLInputElement>('disable-paymaster').checked;
  });
  $('check-network').addEventListener('click', async () => {
    if (signing) return showToast('warn', 'Wait for the current authorization to finish.');
    if (session) await refreshVaultState();
    else await runChainReadinessCheck();
  });
  const lookup = $<HTMLButtonElement>('lookup-operation');
  const field = $<HTMLInputElement>('lookup-hash');
  const status = $('lookup-status');
  field.addEventListener('input', () => {
    ++lookupRevision;
    lookup.disabled = false;
    status.textContent = '';
  });
  lookup.addEventListener('click', async () => {
    if (needsEndpointReview()) {
      status.textContent = endpointWarning;
      return;
    }
    const hash = field.value.trim();
    if (!/^0x[0-9a-f]{64}$/i.test(hash)) {
      status.textContent = 'Enter a 32-byte UserOp hash beginning with 0x.';
      return;
    }
    const revision = ++lookupRevision;
    lookup.disabled = true;
    status.textContent = 'Checking the saved bundler for ' + getActiveChain().name + '…';
    try {
      const result = await confirmOperation(hash as Hex, () => bundlerRpc('eth_getUserOperationReceipt', [hash]),
        1, undefined, undefined, { entryPoint: ENTRY_POINT_V07 });
      if (revision === lookupRevision) status.textContent = 'Bundler reports success. Bundle transaction ' + result.txHash + '. Check vault state before retrying.';
    } catch (e) {
      if (revision === lookupRevision) status.textContent = e instanceof RevertedOperation || e instanceof PendingOperation
        ? e.message : 'Could not confirm. Check the selected network and bundler before retrying.';
    } finally {
      if (revision === lookupRevision) lookup.disabled = false;
    }
  });
  $('support-summary').addEventListener('click', () => {
    const area = $<HTMLTextAreaElement>('support-json');
    area.value = JSON.stringify(diagnostics(activeReadiness, {
      settingsBlocked: needsEndpointReview(), custom: isUsingCustomRpc(), fallback: selectedRead?.index !== undefined && selectedRead.index > 0,
      customBundler: Boolean(endpoints[activeChainSlug]?.bundler), paymaster: Boolean(getPaymasterUrl()),
      accountError: Boolean(session?.stateError), simulation: localNodeConfirmed && localEndpointsOnly(),
      pending: Boolean(session && pendingOps.has(pendingStorageKey(activeChainSlug, session.vaultAddress))),
      release: PUBLIC_LIVE_RELEASE_ENABLED,
      lastSubmissionCode,
    }), null, 2);
    area.focus();
    area.select();
  });
}

function wireEvents() {
  $('btn-check-later').addEventListener('click', () => receiptPoll?.abort());
  const cancelButtons: Record<string, string> = {
    'modal-rotate': 'btn-rotate-cancel-modal', 'modal-upgrade': 'btn-upgrade-cancel-modal',
    'modal-guardian': 'btn-guardian-cancel-modal', 'modal-eip1271': 'btn-eip1271-close',
    'modal-airgap': 'btn-airgap-cancel',
  };
  document.querySelectorAll('dialog').forEach(dialog => {
    dialog.addEventListener('cancel', event => {
      event.preventDefault();
      if (dialog.id === 'proof-overlay') receiptPoll?.abort();
      if (cancelButtons[dialog.id]) $(cancelButtons[dialog.id]).click();
    });
  });
  document.querySelectorAll('.scheme-grid').forEach(grid => {
    const sync = () => grid.querySelectorAll('button').forEach(button =>
      button.setAttribute('aria-pressed', String(button.classList.contains('selected'))));
    grid.addEventListener('click', sync);
    sync();
  });
  const chainSel = $<HTMLSelectElement>('chain-select');
  chainSel.value = activeChainSlug;
  chainSel.addEventListener('change', async () => {
    if (signing) { chainSel.value = activeChainSlug; return; }
    ++sessionGeneration;
    ++estimateGeneration;
    assetBalances = [];
    lastFeeEstimate = null;
    if (session) {
      session.stateError = 'Checking vault on the selected network…';
      session.scheme = activeScheme(session.initialValidator);
      session.activeValidator = session.initialValidator;
      session.idCom = session.initialIdCom;
      session.activeGuardian = session.initialGuardian;
      session.deployed = false;
    }
    activeChainSlug = chainSel.value as ChainConfig['slug'];
    clearLookup();
    restorePendingOp();
    try {
      localStorage.setItem(CHAIN_STORAGE_KEY, activeChainSlug);
    } catch {
      // ignore
    }
    if (session) {
      await Promise.all([fetchUsdPrices(), refreshVaultState()]);
      if ($('screen-send').classList.contains('active')) {
        populateSendAssets();
        renderSendReadiness();
        scheduleFeeEstimate();
      }
      if ($('screen-receive').classList.contains('active')) {
        await renderReceiveScreen();
      }
    } else {
      await runChainReadinessCheck();
    }
  });

  document.querySelectorAll('#onboard-scheme-grid .scheme-card').forEach((card) => {
    card.addEventListener('click', () => {
      selectedScheme = card.getAttribute('data-scheme') as Scheme;
      document
        .querySelectorAll('#onboard-scheme-grid .scheme-card')
        .forEach((c) => c.classList.toggle('selected', c === card));
      applyReadinessToUi();
    });
  });

  document.querySelectorAll('#onboard-guardian-grid .scheme-card').forEach((card) => {
    card.addEventListener('click', () => {
      selectedCustodyMode = card.getAttribute('data-mode') as 'pure-pq' | 'hybrid-2of2';
      document
        .querySelectorAll('#onboard-guardian-grid .scheme-card')
        .forEach((c) => c.classList.toggle('selected', c === card));
      $('onboard-guardian-panel').style.display =
        selectedCustodyMode === 'hybrid-2of2' ? 'block' : 'none';
    });
  });

  const wireConnectBtn = (btnId: string, inputId: string) => {
    $(btnId).addEventListener('click', async () => {
      try {
        const addr = await connectEip1193Guardian();
        $<HTMLInputElement>(inputId).value = addr;
        showToast('info', `Connected wallet account ${addr.slice(0, 10)}...${addr.slice(-6)}.`);
      } catch (err) {
        showToast('error', err instanceof Error ? err.message : String(err));
      }
    });
  };
  wireConnectBtn('btn-connect-guardian-onboard', 'onboard-guardian-input');
  wireConnectBtn('btn-connect-guardian-import', 'import-guardian');
  wireConnectBtn('btn-connect-guardian-watch', 'watch-guardian-input');
  wireConnectBtn('btn-connect-guardian-modal', 'guardian-new-addr');

  document.querySelectorAll('#send-mode-grid .scheme-card').forEach((card) => {
    card.addEventListener('click', () => {
      sendMode = card.getAttribute('data-send-mode') as 'transfer' | 'contract' | 'batch';
      document
        .querySelectorAll('#send-mode-grid .scheme-card')
        .forEach((c) => c.classList.toggle('selected', c === card));
      $('send-transfer-fields').style.display = sendMode === 'transfer' ? 'block' : 'none';
      $('send-contract-fields').style.display = sendMode === 'contract' ? 'block' : 'none';
      $('send-batch-fields').style.display = sendMode === 'batch' ? 'block' : 'none';
      scheduleFeeEstimate();
    });
  });

  $('btn-watch-only').addEventListener('click', () => showScreen('watch'));
  $('btn-watch-back').addEventListener('click', () => showScreen('onboard'));
  $('watch-mode-select').addEventListener('change', () => {
    const mode = $<HTMLSelectElement>('watch-mode-select').value;
    $('watch-single-wrap').style.display = mode === 'sphincs-c7' ? 'block' : 'none';
    $('watch-multisig-wrap').style.display = mode === 'pq-multisig' ? 'block' : 'none';
  });
  $('btn-confirm-watch').addEventListener('click', async () => {
    const mode = $<HTMLSelectElement>('watch-mode-select').value as 'sphincs-c7' | 'pq-multisig';
    const guardRaw = $<HTMLInputElement>('watch-guardian-input').value.trim();
    let guardianAddr: Address = ZERO_ADDRESS;
    if (guardRaw) {
      if (!isAddress(guardRaw)) {
        showToast('error', 'Guardian address must be a valid 0x Ethereum address (or leave blank for Pure PQ).');
        return;
      }
      guardianAddr = getAddress(guardRaw);
    }
    try {
      if (mode === 'sphincs-c7') {
        const rawCom = $<HTMLInputElement>('watch-idcom-input').value.trim().toLowerCase() as Hex;
        if (!isValidSphincsCommitment(rawCom)) {
          throw new Error('Enter a valid 32-byte SPHINCS- C7 commitment (0x + 64 hex chars, non-zero halves).');
        }
        await openWatchOnlyVault({ scheme: 'sphincs-c7', idCom: rawCom, guardian: guardianAddr });
      } else {
        const threshold = Number($<HTMLInputElement>('watch-ms-threshold').value);
        const lines = $<HTMLTextAreaElement>('watch-ms-signers')
          .value.split(/[\r\n,]+/)
          .map((s) => s.trim())
          .filter(Boolean);
        const cfg = buildMultisigConfig(threshold, lines);
        await openWatchOnlyVault({
          scheme: 'pq-multisig',
          idCom: cfg.multisigIdCom,
          guardian: guardianAddr,
          multisig: { threshold: cfg.threshold, sortedSigners: cfg.sortedSigners },
        });
      }
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    }
  });

  $('btn-airgap-copy-req').addEventListener('click', (e) => {
    const txt = $<HTMLTextAreaElement>('airgap-req-out').value;
    if (txt) copyText(txt, e.currentTarget as HTMLElement);
  });
  $('btn-airgap-dl-req').addEventListener('click', () => {
    const txt = $<HTMLTextAreaElement>('airgap-req-out').value;
    if (!txt) return;
    const blob = new Blob([txt], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zkace-signing-request-${Date.now()}.json`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 5000);
  });
  $('btn-airgap-cancel').addEventListener('click', () => {
    toggleDialog('modal-airgap', false);
    if (airgapPending) {
      airgapPending.reject(new Error('Air-gapped signing cancelled.'));
      airgapPending = null;
    }
  });
  $('btn-airgap-submit').addEventListener('click', async () => {
    if (!airgapPending) return;
    const errEl = $('airgap-modal-error');
    errEl.textContent = '';
    const raw = $<HTMLTextAreaElement>('airgap-sig-input').value.trim();
    try {
      let sigHex: Hex;
      if (raw.startsWith('{')) {
        const parsed = JSON.parse(raw) as { signature?: string };
        if (!parsed.signature || !/^0x[0-9a-fA-F]+$/.test(parsed.signature)) {
          throw new Error('SignedBundle JSON missing valid 0x-prefixed `signature` field.');
        }
        sigHex = parsed.signature as Hex;
      } else {
        const cleaned = raw.startsWith('0x') ? raw : `0x${raw}`;
        if (!/^0x([0-9a-fA-F]{2})+$/.test(cleaned)) {
          throw new Error('Paste a valid even-length 0x-prefixed signature hex string or SignedBundle JSON.');
        }
        sigHex = cleaned as Hex;
      }
      const pending = airgapPending;
      await pending.validate(sigHex);
      if (pending !== airgapPending) return;
      airgapPending = null;
      toggleDialog('modal-airgap', false);
      pending.resolve(sigHex);
    } catch (err) {
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = err instanceof Error ? err.message : String(err);
      errEl.appendChild(d);
    }
  });

  $('btn-create').addEventListener('click', () => {
    pendingCreateMnemonic = generateMnemonic(wordlist, 256);
    const words = pendingCreateMnemonic.split(' ');
    const grid = $('mnemonic-display');
    grid.textContent = '';
    words.forEach((w, idx) => {
      const cell = document.createElement('div');
      cell.className = 'mnemonic-word';
      const num = document.createElement('span');
      num.className = 'mnemonic-num';
      num.textContent = String(idx + 1);
      const word = document.createElement('span');
      word.textContent = w;
      cell.append(num, word);
      grid.appendChild(cell);
    });
    $<HTMLInputElement>('chk-backup-confirm').checked = false;
    $<HTMLButtonElement>('btn-confirm-create').disabled = true;
    showScreen('create');
  });

  $('btn-create-back').addEventListener('click', () => {
    pendingCreateMnemonic = null;
    $('mnemonic-display').textContent = '';
    $<HTMLInputElement>('chk-backup-confirm').checked = false;
    showScreen('onboard');
  });

  $('btn-copy-mnemonic').addEventListener('click', (e) => {
    if (pendingCreateMnemonic) copySensitiveText(pendingCreateMnemonic, e.currentTarget as HTMLElement);
  });

  $('chk-backup-confirm').addEventListener('change', (e) => {
    $<HTMLButtonElement>('btn-confirm-create').disabled = !(e.currentTarget as HTMLInputElement).checked;
  });

  $('btn-confirm-create').addEventListener('click', async () => {
    if (!pendingCreateMnemonic) return;
    let guardianAddr: Address = ZERO_ADDRESS;
    if (selectedCustodyMode === 'hybrid-2of2') {
      const raw = $<HTMLInputElement>('onboard-guardian-input').value.trim();
      if (!isAddress(raw) || raw.toLowerCase() === ZERO_ADDRESS) {
        showToast('error', 'Enter or connect a valid non-zero 2-of-2 guardian address first.');
        showScreen('onboard');
        return;
      }
      guardianAddr = getAddress(raw);
    }
    const phrase = pendingCreateMnemonic;
    pendingCreateMnemonic = null;
    $('mnemonic-display').textContent = '';
    try {
      await unlockWithMnemonic(phrase, selectedScheme, guardianAddr, undefined, true);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
      showScreen('onboard');
    }
  });

  $('btn-import').addEventListener('click', () => {
    $<HTMLSelectElement>('import-scheme').value = selectedScheme;
    if (selectedCustodyMode === 'hybrid-2of2') {
      $<HTMLInputElement>('import-guardian').value = $<HTMLInputElement>('onboard-guardian-input').value.trim();
    }
    showScreen('import');
  });

  $('btn-import-back').addEventListener('click', () => {
    $<HTMLTextAreaElement>('import-mnemonic').value = '';
    showScreen('onboard');
  });

  $('btn-confirm-import').addEventListener('click', async () => {
    const phrase = $<HTMLTextAreaElement>('import-mnemonic').value;
    const scheme = $<HTMLSelectElement>('import-scheme').value as Scheme;
    const guardRaw = $<HTMLInputElement>('import-guardian').value.trim();
    let guardianAddr: Address = ZERO_ADDRESS;
    if (guardRaw) {
      if (!isAddress(guardRaw)) {
        showToast('error', 'Guardian address must be a valid 0x Ethereum address (or leave blank for Pure PQ).');
        return;
      }
      guardianAddr = getAddress(guardRaw);
    }
    try {
      await unlockWithMnemonic(phrase, scheme, guardianAddr,
        recoveryAddress($<HTMLInputElement>('import-address').value));
      $<HTMLTextAreaElement>('import-mnemonic').value = '';
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    }
  });

  $('btn-logout').addEventListener('click', () => void lockVault());

  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-screen');
      if (target) showScreen(target);
    });
  });

  $('btn-send').addEventListener('click', () => {
    if (!currentPolicy().canSend) {
      showToast('error', currentPolicy().blockReason);
      return;
    }
    showScreen('send');
  });
  $('btn-receive').addEventListener('click', () => {
    if (!currentPolicy().canReceive) {
      showToast('error', currentPolicy().blockReason);
      return;
    }
    showScreen('receive');
  });
  $('btn-send-back').addEventListener('click', () => showScreen('dashboard'));
  $('btn-receive-back').addEventListener('click', () => showScreen('dashboard'));

  $('btn-copy-addr').addEventListener('click', (e) => {
    if (session && currentPolicy().canDisplayDepositAddress) {
      copyText(session.vaultAddress, e.currentTarget as HTMLElement);
    }
  });
  $('btn-copy-receive').addEventListener('click', (e) => {
    if (session && currentPolicy().canDisplayDepositAddress) {
      copyText(session.vaultAddress, e.currentTarget as HTMLElement);
    }
  });

  $('send-asset').addEventListener('change', () => {
    updateSendAssetMeta();
    scheduleFeeEstimate();
  });
  $('send-to').addEventListener('input', () => scheduleFeeEstimate());
  $('send-amount').addEventListener('input', () => {
    updateSendUsdPreview();
    scheduleFeeEstimate();
  });
  $('exec-target').addEventListener('input', () => scheduleFeeEstimate());
  $('exec-value').addEventListener('input', () => scheduleFeeEstimate());
  $('exec-data').addEventListener('input', () => scheduleFeeEstimate());
  $('batch-json-input').addEventListener('input', () => scheduleFeeEstimate());

  $('btn-send-max').addEventListener('click', () => {
    if (!currentPolicy().canSend) return;
    const asset = getSelectedSendAsset();
    if (!asset) return;
    let maxWei = asset.balance;
    if (!asset.tokenAddress && !lastFeeEstimate?.paymaster) {
      const reserve = lastFeeEstimate ? (lastFeeEstimate.totalEstimatedEthWei * 12n) / 10n : 200_000_000_000_000n;
      maxWei = asset.balance > reserve ? asset.balance - reserve : 0n;
    }
    $<HTMLInputElement>('send-amount').value = formatUnits(maxWei, asset.decimals);
    updateSendUsdPreview();
    scheduleFeeEstimate();
  });

  for (const id of ['send-asset', 'send-to', 'send-amount', 'exec-target', 'exec-data', 'exec-value', 'batch-json-input']) {
    $(id).addEventListener('input', () => { $('send-inline-error').textContent = ''; });
  }

  $('btn-authorize').addEventListener('click', () => void handleSendSubmit());

  $('btn-pause').addEventListener('click', () => void handlePauseToggle());
  $('btn-sign-eip1271').addEventListener('click', () => void handleSignEip1271Click());
  $('btn-eip1271-close').addEventListener('click', () => {
    toggleDialog('modal-eip1271', false);
  });
  $('eip1271-input').addEventListener('input', clearSignatureResult);
  $('eip1271-mode').addEventListener('change', clearSignatureResult);
  $('btn-eip1271-submit').addEventListener('click', () => void handleSignEip1271Submit());
  $('btn-eip1271-copy').addEventListener('click', (e) => {
    const sig = $<HTMLTextAreaElement>('eip1271-sig-out').value.trim();
    if (sig) copyText(sig, e.currentTarget as HTMLElement);
  });
  $('btn-invalidate-sigs').addEventListener('click', () => void handleInvalidateSignatures());
  $('btn-rotate').addEventListener('click', () => void handleRotateClick());
  $('btn-cancel-rotate').addEventListener('click', () => void handleCancelRotation());
  $('btn-upgrade-validator').addEventListener('click', () => void handleUpgradeClick());
  $('btn-cancel-upgrade').addEventListener('click', () => void handleCancelUpgrade());
  $('btn-guardian').addEventListener('click', () => void handleGuardianClick());
  $('btn-cancel-guardian').addEventListener('click', () => void handleCancelGuardian());
  $('guardian-action-select').addEventListener('change', updateGuardianModalFields);
  $('btn-guardian-cancel-modal').addEventListener('click', () => {
    toggleDialog('modal-guardian', false);
  });
  $('btn-guardian-submit').addEventListener('click', async () => {
    if (!session) return;
    const policy = currentPolicy();
    if (!policy.canExecuteSecurityTx) {
      showToast('error', policy.blockReason);
      return;
    }
    const errEl = $('guardian-modal-error');
    errEl.textContent = '';
    const action = $<HTMLSelectElement>('guardian-action-select').value;
    let targetGuardian: Address = ZERO_ADDRESS;
    if (action === 'set') {
      const raw = $<HTMLInputElement>('guardian-new-addr').value.trim();
      if (!isAddress(raw) || raw.toLowerCase() === ZERO_ADDRESS) {
        const d = document.createElement('div');
        d.className = 'alert alert-error';
        d.textContent = 'Enter or connect a valid non-zero guardian address.';
        errEl.appendChild(d);
        return;
      }
      targetGuardian = getAddress(raw);
    }
    if (targetGuardian.toLowerCase() === session.vaultAddress.toLowerCase()) {
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = 'Guardian cannot be the vault address itself (blocked on-chain to prevent self-bricking).';
      errEl.appendChild(d);
      return;
    }
    if (targetGuardian.toLowerCase() === session.activeGuardian.toLowerCase()) {
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = 'Target guardian matches the current on-chain guardian.';
      errEl.appendChild(d);
      return;
    }
    const gen = sessionGeneration;
    if (targetGuardian !== ZERO_ADDRESS) {
      const submit = $<HTMLButtonElement>('btn-guardian-submit');
      if (submit.disabled) return;
      submit.disabled = true;
      errEl.textContent = 'Checking the proposed guardian…';
      try {
        const gCode = await getPublicClient().getCode({ address: targetGuardian });
        if (gen !== sessionGeneration || !$<HTMLDialogElement>('modal-guardian').open) return;
        errEl.textContent = '';
        if (getAddress($<HTMLInputElement>('guardian-new-addr').value.trim()) !== targetGuardian ||
            $<HTMLSelectElement>('guardian-action-select').value !== action) {
          throw new Error('Guardian selection changed.');
        }
        if (gCode && gCode !== '0x' && !/^0xef0100[0-9a-f]{40}$/i.test(gCode)) {
          const d = document.createElement('div');
          d.className = 'alert alert-error';
          d.textContent =
            'Selected address has smart-contract bytecode (not an EOA or EIP-7702 delegated EOA). ' +
            '2-of-2 Hybrid guardian uses ECDSA ecrecover and requires an EOA/hardware key.';
          errEl.appendChild(d);
          return;
        }
      } catch {
        if (gen === sessionGeneration) errEl.textContent = 'Could not confirm the proposed guardian. Check the address and RPC, then retry.';
        return;
      } finally {
        submit.disabled = false;
      }
    }
    try {
      toggleDialog('modal-guardian', false);
      const callData = encodeFunctionData({
        abi: ACCOUNT_V2_ABI,
        functionName: 'proposeGuardianUpdate',
        args: [targetGuardian],
      });
      const label =
        targetGuardian === ZERO_ADDRESS
          ? 'Propose Quantum Sunset (Pure PQ)'
          : `Propose Guardian ${targetGuardian.slice(0, 10)}...`;
      const res = await submitVaultUserOp(callData, label);
      hideOverlay();
      showToast(
        'success',
        targetGuardian === ZERO_ADDRESS
          ? 'Quantum Sunset proposed! Confirm in 48 hours to disable ECDSA and return to Pure PQ.'
          : '2-of-2 Guardian update proposed! 48-hour timelock started.',
        res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
      );
      await refreshVaultState();
    } catch (err) {
      if (err instanceof SessionChangedError) return;
      hideOverlay();
      showToast('error', err instanceof Error ? err.message : String(err));
    }
  });

  for (const id of ['rotate-mnemonic-input', 'rotate-commitments', 'rotate-threshold']) {
    $(id).addEventListener('input', () => { $<HTMLInputElement>('chk-rotate-saved').checked = false; });
  }
  $('btn-rotate-gen').addEventListener('click', () => {
    $<HTMLInputElement>('chk-rotate-saved').checked = false;
    const fresh = generateMnemonic(wordlist, 256);
    $<HTMLTextAreaElement>('rotate-mnemonic-input').value = fresh;
    $('btn-rotate-copy').style.display = 'inline-flex';
  });
  $('btn-rotate-copy').addEventListener('click', (e) => {
    const txt = $<HTMLTextAreaElement>('rotate-mnemonic-input').value.trim();
    if (txt) copySensitiveText(txt, e.currentTarget as HTMLElement);
  });
  $('btn-rotate-cancel-modal').addEventListener('click', () => {
    $<HTMLTextAreaElement>('rotate-mnemonic-input').value = '';
    toggleDialog('modal-rotate', false);
  });
  $('btn-rotate-submit').addEventListener('click', async () => {
    if (!session) return;
    const policy = currentPolicy();
    if (!policy.canExecuteSecurityTx) {
      showToast('error', policy.blockReason);
      return;
    }
    const errEl = $('rotate-modal-error');
    errEl.textContent = '';
    const phrase = $<HTMLTextAreaElement>('rotate-mnemonic-input').value.trim().toLowerCase().replace(/\s+/g, ' ');
    if (!$<HTMLInputElement>('chk-rotate-saved').checked) {
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = 'Back up the new credentials and original vault address before proposing rotation.';
      errEl.appendChild(d);
      return;
    }
    if (!session.watchOnly && !validateMnemonic(phrase, wordlist)) {
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = 'Invalid English BIP-39 phrase. Check the words, order and checksum.';
      errEl.appendChild(d);
      return;
    }
    try {
      let commitment: Hex;
      const gen = sessionGeneration;
      if (session.watchOnly) {
        commitment = rotationCommitment(session.scheme, $<HTMLTextAreaElement>('rotate-commitments').value,
          Number($<HTMLInputElement>('rotate-threshold').value));
      } else {
        showOverlay('Deriving New Commitment', 'Computing the new identity inside the Web Worker…');
        ({ commitment } = await callWorker<{ commitment: Hex }>('deriveNewCommitment', {
          mnemonic: phrase, scheme: session.scheme,
        }));
        assertCurrent(gen);
      }
      if (commitment.toLowerCase() === session.idCom.toLowerCase()) throw new Error('Choose a new identity.');
      toggleDialog('modal-rotate', false);
      $<HTMLTextAreaElement>('rotate-mnemonic-input').value = '';

      const callData = encodeFunctionData({
        abi: ACCOUNT_V2_ABI,
        functionName: 'proposeIdentityRotation',
        args: [commitment],
      });
      const res = await submitVaultUserOp(callData, 'Propose Identity Rotation');
      hideOverlay();
      showToast(
        'success',
        'Identity rotation proposed! 48-hour timelock started.',
        res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
      );
      await refreshVaultState();
    } catch (err) {
      if (err instanceof SessionChangedError) return;
      hideOverlay();
      const message = err instanceof Error ? err.message : String(err);
      if ($('modal-rotate').classList.contains('active')) {
        const d = document.createElement('div');
        d.className = 'alert alert-error';
        d.textContent = message;
        errEl.replaceChildren(d);
      } else showToast('error', message);
    }
  });

  $('upgrade-preset').addEventListener('change', updateUpgradeModalFields);
  $('btn-upgrade-cancel-modal').addEventListener('click', () => {
    toggleDialog('modal-upgrade', false);
  });
  $('btn-upgrade-submit').addEventListener('click', async () => {
    if (!session) return;
    const policy = currentPolicy();
    if (!policy.canExecuteSecurityTx) {
      showToast('error', policy.blockReason);
      return;
    }
    const errEl = $('upgrade-modal-error');
    errEl.textContent = '';
    const mode = $<HTMLSelectElement>('upgrade-preset').value;
    const gen = sessionGeneration;

    try {
      let targetValidator: Address;
      let targetCom: Hex;

      if (mode === 'custom' || mode === 'pq-multisig' || session.watchOnly) {
        const addrRaw = mode === 'custom' ? $<HTMLInputElement>('upgrade-custom-addr').value.trim()
          : validatorForScheme(mode as Scheme);
        const comRaw = $<HTMLInputElement>('upgrade-custom-com').value.trim();
        if (!isAddress(addrRaw)) throw new Error('Enter a valid IPqValidator contract address.');
        if (!/^0x[0-9a-fA-F]{64}$/.test(comRaw)) throw new Error('Commitment must be a 32-byte 0x-prefixed hex value.');
        targetValidator = getAddress(addrRaw);
        targetCom = comRaw as Hex;
        if (targetValidator === V2_CONTRACTS.sphincsC7Validator && !isValidSphincsCommitment(targetCom)) {
          throw new Error('Invalid SPHINCS commitment.');
        }
      } else if (mode === 'sphincs-c7') {
        targetValidator = V2_CONTRACTS.sphincsC7Validator;
        targetCom = session.sphincsCom;
      } else {
        targetValidator = V2_CONTRACTS.starkVerifierV2;
        if (!session.starkCom) {
          showOverlay('Deriving STARK v2 Commitment', 'Computing Poseidon2 commitment inside Web Worker...');
          const res = await callWorker<{ starkCom: Hex }>('computeStarkCommitment');
          assertCurrent(gen);
          session.starkCom = res.starkCom;
        }
        targetCom = session.starkCom;
      }

      if ([ZERO_ADDRESS, session.vaultAddress, ENTRY_POINT_V07].includes(targetValidator)) {
        throw new Error('Choose a compatible validator contract, distinct from the vault and EntryPoint.');
      }
      const known = (['sphincs-c7', 'stark-v2', 'pq-multisig'] as const)
        .find(scheme => validatorForScheme(scheme) === targetValidator);
      if (known && !activeReadiness.schemeVerified[known]) {
        throw new Error('This validator has not been verified on the selected network.');
      }
      const valid = await getPublicClient().readContract({
        address: targetValidator, abi: OFFLINE_VALIDATOR_ABI, functionName: 'isValidCommitment', args: [targetCom],
      });
      assertCurrent(gen);
      if (!$('modal-upgrade').classList.contains('active')) return;
      if (!valid) throw new Error('Target validator does not accept this commitment.');
      toggleDialog('modal-upgrade', false);
      const callData = encodeFunctionData({
        abi: ACCOUNT_V2_ABI,
        functionName: 'proposeValidatorUpgrade',
        args: [targetValidator, targetCom],
      });
      const res = await submitVaultUserOp(callData, 'Propose Validator Upgrade');
      hideOverlay();
      showToast(
        'success',
        `Validator upgrade to ${targetValidator.slice(0, 12)}... proposed! 48-hour timelock started.`,
        res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
      );
      await refreshVaultState();
    } catch (err) {
      if (err instanceof SessionChangedError) return;
      hideOverlay();
      const message = err instanceof Error ? err.message : String(err);
      if ($('modal-upgrade').classList.contains('active')) {
        const d = document.createElement('div');
        d.className = 'alert alert-error';
        d.textContent = message;
        errEl.replaceChildren(d);
      } else showToast('error', message);
    }
  });

  $('btn-save-rpc').addEventListener('click', async () => {
    if (signing) return showToast('warn', 'Finish the current authorization before changing endpoints.');
    const disablePaymaster = $<HTMLInputElement>('disable-paymaster').checked;
    const rawRpc = $<HTMLInputElement>('custom-rpc-input').value.trim();
    const rawBundler = $<HTMLInputElement>('custom-bundler-input').value.trim();
    const rawPaymaster = $<HTMLInputElement>('custom-paymaster-input').value.trim();
    let rpc = '';
    let bundler = '';
    let paymaster = '';
    try {
      rpc = validateEndpointUrl(rawRpc);
      bundler = validateEndpointUrl(rawBundler);
      paymaster = disablePaymaster ? '' : validateEndpointUrl(rawPaymaster);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
      return;
    }
    const all = getAllEndpointOverrides();
    all[activeChainSlug] = {
      ...(rpc ? { rpc } : {}),
      ...(bundler ? { bundler } : {}),
      ...(disablePaymaster ? { disablePaymaster } : paymaster ? { paymaster } : {}),
    };
    try {
      localStorage.setItem(ENDPOINTS_STORAGE_KEY, JSON.stringify(all));
    } catch {
      showToast('error', 'Browser storage unavailable. Endpoints were not changed.');
      return;
    }
    endpoints = all;
    clearLookup();
    usdPrices = {};
    ++sessionGeneration;
    restorePendingOp();
    ++estimateGeneration;
    lastFeeEstimate = null;
    endpointFormChain = undefined;
    showToast('info', `Updated endpoints for ${getActiveChain().name}. Re-verifying contract bytecode...`);
    if (session) await refreshVaultState();
    else await runChainReadinessCheck();
  });

  $('btn-reset-rpc').addEventListener('click', async () => {
    if (signing) return showToast('warn', 'Finish the current authorization before changing endpoints.');
    const all = getAllEndpointOverrides();
    delete all[activeChainSlug];
    try {
      localStorage.setItem(ENDPOINTS_STORAGE_KEY, JSON.stringify(all));
    } catch {
      showToast('error', 'Browser storage unavailable. Endpoints were not changed.');
      return;
    }
    endpoints = all;
    clearLookup();
    usdPrices = {};
    ++sessionGeneration;
    restorePendingOp();
    ++estimateGeneration;
    lastFeeEstimate = null;
    endpointFormChain = undefined;
    $<HTMLInputElement>('custom-rpc-input').value = '';
    $<HTMLInputElement>('custom-bundler-input').value = '';
    $<HTMLInputElement>('custom-paymaster-input').value = '';
    showToast('info', `Reset ${getActiveChain().name} to configured defaults.`);
    if (session) await refreshVaultState();
    else await runChainReadinessCheck();
  });

  for (const evName of ['pointerdown', 'keydown', 'touchstart'] as const) {
    window.addEventListener(evName, () => resetIdleTimer(), { passive: true });
  }

  window.addEventListener('beforeunload', () => {
    if (worker) {
      try {
        worker.postMessage({ id: ++workerReqId, type: 'lock' });
      } catch {
        // ignore
      }
    }
  });
}

// ── Boot ───────────────────────────────────────────────────

wireEvents();
wirePreview();
applyReadinessToUi();
void callWorker('warmup').catch(() => {});
