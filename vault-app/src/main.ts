// ============================================================
// ZK-ACE Vault v2 — Modular Post-Quantum ERC-4337 Wallet
// ============================================================
//
// Pure client-side ERC-4337 v0.7 smart account wallet.
// - Default validator: SPHINCS- C7 (ERC-7913 + Keccak-256, ~96k–104k gas verify, ~257.6k handleOps)
// - Optional validator: True-ZK STARK v2 (128-row CSPRNG-blinded Poseidon2, ~3.92M gas, ~24.8 KB)
// - All PBKDF2 + WASM crypto runs inside an isolated Web Worker; secrets zeroized on lock.
// - STRICT FAIL-CLOSED POLICY: verifies EntryPoint v0.7, CREATE2 deployer, ZkAceAccountFactoryV2
//   (exact bytecode hash + immutables), and active validator bytecode by read-only RPC per chain.
//   Until verified on-chain, deposit addresses, QR codes, Receive, Send, and UserOp actions stay disabled.
// ============================================================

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
  http,
  isAddress,
  parseUnits,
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
  schemeLabel,
  validateEndpointUrl,
  validatorForScheme,
  type ChainConfig,
  type HybridEip1271TypedData,
  type HybridUserOpTypedData,
  type Scheme,
} from './chains';
import {
  createCheckingReadiness,
  getVaultAccessPolicy,
  verifyChainReadiness,
  type ChainReadinessReport,
  type ContractCheckResult,
  type VaultAccessPolicy,
} from './readiness';

// ── Storage Keys ───────────────────────────────────────────

const ENDPOINTS_STORAGE_KEY = 'zkace:v2:endpoints';
const CHAIN_STORAGE_KEY = 'zkace:v2:chain';

// ── Types ──────────────────────────────────────────────────

interface EndpointOverrides {
  rpc?: string;
  bundler?: string;
  paymaster?: string;
}

interface AssetBalance {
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
      'No EIP-1193 wallet detected (MetaMask / Rabby / Ledger). Install a browser wallet or paste your hardware address manually.',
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
      `2-of-2 Hybrid vault requires hardware/classical EIP-712 cosignature from guardian ${expectedGuardian}, but no EIP-1193 wallet (MetaMask/Rabby/Ledger) is available in this browser.`,
    );
  }
  const accounts = (await provider.request({ method: 'eth_requestAccounts' })) as string[];
  const connected = accounts?.[0] && isAddress(accounts[0]) ? getAddress(accounts[0]) : null;
  if (!connected || connected.toLowerCase() !== expectedGuardian.toLowerCase()) {
    throw new Error(
      `Connected wallet (${connected ?? 'none'}) does not match vault 2-of-2 guardian ${expectedGuardian}. Switch accounts in your hardware wallet and retry.`,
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
        `Connected guardian wallet is on chain ${Number(BigInt(observedHexChainId))}, expected chain ${expectedChainId}. Switch network in your wallet and retry.`,
      );
    }
  }
  const sig = (await provider.request({
    method: 'eth_signTypedData_v4',
    params: [connected, JSON.stringify(typedData)],
  })) as Hex;
  if (!sig || !/^0x[0-9a-fA-F]{130}$/.test(sig)) {
    throw new Error('Guardian wallet returned an invalid ECDSA signature (expected 65 bytes).');
  }
  return sig;
}

interface VaultSession {
  scheme: Scheme;
  watchOnly: boolean;
  multisig?: { threshold: number; sortedSigners: Hex[] };
  initialValidator: Address;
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

interface PaymasterSponsorship {
  paymaster: Address;
  paymasterData: Hex;
  paymasterVerificationGasLimit: bigint;
  paymasterPostOpGasLimit: bigint;
  isFinal: boolean;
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
    worker.onmessage = (ev: MessageEvent) => {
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
      const err = new Error(ev.message || 'Crypto worker crashed');
      for (const [, entry] of workerPending) entry.reject(err);
      workerPending.clear();
    };
  }
  return worker;
}

function callWorker<T = any>(type: string, payload?: unknown): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const id = ++workerReqId;
    workerPending.set(id, { resolve, reject });
    getWorker().postMessage({ id, type, payload });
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
let pendingCreateMnemonic: string | null = null;

// Fail closed from first frame until live read-only bytecode verification passes
let activeReadiness: ChainReadinessReport = createCheckingReadiness(CHAINS[activeChainSlug].id);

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
        void lockVault('Auto-locked after 15 minutes of inactivity. All secret keys zeroized in Web Worker memory.');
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

function currentPolicy(): VaultAccessPolicy {
  return getVaultAccessPolicy(activeReadiness, currentScheme(), getActiveChain().name);
}

function showOverlay(status: string, detail: string) {
  $('proof-status').textContent = status;
  $('proof-detail').textContent = detail;
  $('proof-overlay').classList.add('active');
}

function hideOverlay() {
  $('proof-overlay').classList.remove('active');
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
  if (target) target.classList.add('active');

  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.getAttribute('data-screen') === name);
  });

  const loggedIn = Boolean(session);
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
    if (saved && saved in CHAINS) return saved as ChainConfig['slug'];
  } catch {
    // ignore
  }
  return 'arbitrum';
}

function getAllEndpointOverrides(): Record<string, EndpointOverrides> {
  try {
    const raw = localStorage.getItem(ENDPOINTS_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as Record<string, EndpointOverrides>) : {};
  } catch {
    return {};
  }
}

function getActiveChain(): ChainConfig {
  return CHAINS[activeChainSlug];
}

function isUsingCustomRpc(slug: ChainConfig['slug'] = activeChainSlug): boolean {
  return Boolean(getAllEndpointOverrides()[slug]?.rpc?.trim());
}

function getRpcUrl(slug: ChainConfig['slug'] = activeChainSlug): string {
  const raw = getAllEndpointOverrides()[slug]?.rpc?.trim() || '';
  if (raw) {
    try {
      return validateEndpointUrl(raw);
    } catch {
      // fall back safely if corrupted in localStorage
    }
  }
  return CHAINS[slug].defaultRpc;
}

function getBundlerUrl(slug: ChainConfig['slug'] = activeChainSlug): string {
  const raw = getAllEndpointOverrides()[slug]?.bundler?.trim() || '';
  if (raw) {
    try {
      return validateEndpointUrl(raw);
    } catch {
      // fall back safely if corrupted in localStorage
    }
  }
  return CHAINS[slug].defaultBundlerRpc;
}

function getPaymasterUrl(slug: ChainConfig['slug'] = activeChainSlug): string {
  const raw = getAllEndpointOverrides()[slug]?.paymaster?.trim() || '';
  if (raw) {
    try {
      return validateEndpointUrl(raw);
    } catch {
      // ignore corrupted entry
    }
  }
  return '';
}

function getPublicClient(): PublicClient {
  const cfg = getActiveChain();
  return createPublicClient({
    chain: cfg.viemChain,
    transport: http(getRpcUrl(), { timeout: 12_000 }),
  });
}

// ── Read-Only Bytecode Verification (Fail-Closed) ──────────

function describeContractCheck(check: ContractCheckResult, extraOk?: string): string {
  if (activeReadiness.status === 'checking') return `${check.address} · Checking RPC...`;
  if (!check.hasCode) return `${check.address} · MISSING (not deployed)`;
  if (!check.bytecodeMatched) return `${check.address} · BYTECODE MISMATCH`;
  return `${check.address} · VERIFIED${extraOk ? ` (${extraOk})` : ''}`;
}

function applyReadinessToUi() {
  const cfg = getActiveChain();
  const policy = currentPolicy();
  const customRpc = isUsingCustomRpc();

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
      `Verifying ${cfg.name} contract bytecode via read-only RPC. Deposits, QR codes, and transfers remain disabled until verified.`,
    );
  } else if (!policy.depositsEnabled) {
    strong.textContent = `Preview Only (${cfg.name}) · Deposits Disabled: `;
    span.append(
      strong,
      'ZK-ACE v2 contracts are not verified on this network. Do NOT send real funds; deposit addresses, QR codes, Receive, and Send are locked.',
    );
  } else if (customRpc) {
    strong.textContent = 'Custom RPC Verified (Not Public Mainnet) · Pre-Audit v2: ';
    span.append(
      strong,
      `Exact v2 bytecode matched on custom RPC (${getRpcUrl()}). Do not confuse local/custom RPC testing with public mainnet readiness.`,
    );
  } else {
    strong.textContent = 'Pre-Audit v2 (Bytecode Verified): ';
    span.append(
      strong,
      `Exact v2 contract bytecode verified on ${cfg.name}. Software remains pre-audit — never deposit more than you can afford to test.`,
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
  activeReadiness = createCheckingReadiness(cfg.id);
  applyReadinessToUi();

  const client = getPublicClient();
  const report = await verifyChainReadiness(
    {
      getChainId: () => client.getChainId(),
      getCode: (args) => client.getCode(args),
      readContract: (args) => client.readContract(args) as Promise<Address>,
    },
    cfg.id,
  );

  if (myReadinessGen !== readinessGeneration) return;
  if (expectedGen !== undefined && expectedGen !== sessionGeneration) return;

  activeReadiness = report;
  applyReadinessToUi();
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
      `Connected to custom RPC (${getRpcUrl()}). Exact v2 bytecode matched on this custom endpoint, ` +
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
  $('addr-ep').textContent = describeContractCheck(activeReadiness.entryPoint, 'codehash');
  $('addr-c2').textContent = describeContractCheck(activeReadiness.create2Deployer, 'codehash');
}

// ── Prices & Balances ──────────────────────────────────────

async function fetchUsdPrices(): Promise<void> {
  const ids = new Set<string>(['ethereum']);
  for (const t of getActiveChain().tokens) ids.add(t.coingeckoId);
  try {
    const url = `https://api.coingecko.com/api/v3/simple/price?ids=${Array.from(ids).join(',')}&vs_currencies=usd`;
    const res = await fetch(url);
    if (!res.ok) return;
    const data = (await res.json()) as Record<string, { usd?: number }>;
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
  const current = session;
  const cfg = getActiveChain();

  await runChainReadinessCheck(gen);
  if (gen !== sessionGeneration || !session) return;

  const policy = currentPolicy();
  if (!policy.depositsEnabled) {
    // Do not display live balances/deployment state as depositable when unverified
    current.deployed = false;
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
    if (gen !== sessionGeneration || !session) return;

    const isDeployed = Boolean(code && code !== '0x');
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
      if (gen !== sessionGeneration || !session) return;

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

      if (current.activeValidator.toLowerCase() === V2_CONTRACTS.sphincsC7Validator.toLowerCase()) {
        current.scheme = 'sphincs-c7';
      } else if (current.activeValidator.toLowerCase() === V2_CONTRACTS.starkVerifierV2.toLowerCase()) {
        current.scheme = 'stark-v2';
      } else if (current.activeValidator.toLowerCase() === V2_CONTRACTS.pqMultisigValidator.toLowerCase()) {
        current.scheme = 'pq-multisig';
      }
    } else {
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
          return { tok, bal: 0n };
        }
      }),
    );
    if (gen !== sessionGeneration || !session) return;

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
        balance: bal,
        usdPrice: usdPrices[tok.coingeckoId] || 0,
        tokenAddress: tok.address,
      })),
    ];

    applyReadinessToUi();
  } catch (err) {
    console.warn('refreshVaultState error:', err);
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
      ? `Verified on custom RPC (${getRpcUrl()}) — not public mainnet.`
      : `Bytecode verified on ${cfg.name}. Same deterministic CREATE2 address across verified v2 chains.`;
  } else {
    addrEl.textContent = `${policy.modeLabel} (${cfg.name})`;
    copyBtn.style.display = 'none';
    copyBtn.disabled = true;
    explorerLink.style.display = 'none';
    explorerLink.href = '#';
    multiNote.textContent = `Deposit address hidden — v2 factory/validator bytecode is not verified on ${cfg.name}. Do NOT send real funds.`;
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
        ? `${msTag}${isHybrid ? ' + HW ECDSA' : ''}${airgapTag}`
        : session.scheme === 'sphincs-c7'
          ? (isHybrid ? '2-of-2 Hybrid · SPHINCS⁻ C7 + Hardware ECDSA' : 'SPHINCS⁻ C7 (ERC-7913) · Pure PQ') + airgapTag
          : (isHybrid ? '2-of-2 Hybrid · STARK v2 + Hardware ECDSA' : 'True-ZK STARK v2 · Pure PQ') + airgapTag;

  const list = $('asset-list');
  list.textContent = '';
  for (const asset of assetBalances) {
    const row = document.createElement('div');
    row.className = 'asset-row';
    if (!policy.canSend) {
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
    usdEl.textContent = policy.depositsEnabled && usd > 0 ? formatUsd(usd) : 'Locked';
    bal.append(amtEl, usdEl);

    row.append(icon, info, bal);
    list.appendChild(row);
  }
}

async function renderReceiveScreen() {
  if (!session) return;
  const cfg = getActiveChain();
  const policy = currentPolicy();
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

    addrEl.textContent = `Address hidden — v2 contracts not verified on ${cfg.name}`;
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
    ? `Verified on custom RPC (${getRpcUrl()}). Do NOT send real mainnet funds unless verified on public mainnet.`
    : `Bytecode verified on ${cfg.name}. Vault deploys on your first outgoing transaction. Pre-audit software — test with small amounts only.`;

  try {
    qrContainer.textContent = '';
    const canvas = document.createElement('canvas');
    await QRCode.toCanvas(canvas, session.vaultAddress, {
      width: 196,
      margin: 2,
      color: { dark: '#08080E', light: '#FFFFFF' },
    });
    qrContainer.appendChild(canvas);
  } catch {
    qrContainer.textContent = 'QR unavailable';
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

  const errBox = $('send-inline-error');
  if (disabled) {
    errBox.textContent = '';
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = policy.blockReason;
    errBox.appendChild(d);
    $('fee-estimate').textContent = 'Disabled (Preview Only)';
    $('fee-source').textContent = 'Unverified network';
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
    ? `${policy.modeLabel} on ${getActiveChain().name} (v2 factory/validator not verified)`
    : session.deployed
      ? `Deployed on ${getActiveChain().name}`
      : `Counterfactual on ${getActiveChain().name} (deploys on first UserOp)`;
  $('settings-validator').textContent = `${schemeLabel(session.scheme)} · ${session.activeValidator}`;
  const isHybrid = session.activeGuardian !== ZERO_ADDRESS;
  $('settings-guardian').textContent = isHybrid
    ? `2-of-2 Hybrid (Hardware ECDSA + PQ) · Guardian ${session.activeGuardian}`
    : 'Pure Post-Quantum (Zero ECDSA · guardian = 0x000...000)';
  $('settings-idcom').textContent = `${session.idCom} (public commitment — NOT a deposit address)`;
  $('settings-nonce').textContent = session.zkNonce.toString();
  $('settings-auth-epoch').textContent = session.authEpoch.toString();

  const hasPendingRot = session.pendingIdCom !== ZERO_BYTES32;
  const hasPendingUpg = session.pendingValidator !== ZERO_ADDRESS;
  const hasPendingGuard = session.guardianUpdatePending;
  const rotStatus = hasPendingRot ? `Rotation: ${formatCountdown(session.rotationUnlocksAt)}` : 'No rotation';
  const upgStatus = hasPendingUpg ? `Upgrade: ${formatCountdown(session.validatorUpgradeUnlocksAt)}` : 'No upgrade';
  const guardStatus = hasPendingGuard
    ? `Guardian→${session.pendingGuardian === ZERO_ADDRESS ? 'PurePQ(Sunset)' : session.pendingGuardian.slice(0, 10)}: ${formatCountdown(session.guardianUpdateUnlocksAt)}`
    : 'No guardian change';
  $('settings-timelocks').textContent = `${session.paused ? 'PAUSED' : 'Active'} · ${rotStatus} · ${upgStatus} · ${guardStatus}`;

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
  }

  $('eip1271-label').textContent = txLock
    ? 'Sign Message / Digest (EIP-1271 · Locked — Preview Only)'
    : 'Sign Message / Digest (EIP-1271)';
  $('eip1271-desc').textContent = txLock
    ? 'Requires verified on-chain v2 contracts.'
    : `Produce a PQ EIP-1271 signature bound to authEpoch ${session.authEpoch}${isHybrid ? ' + 2-of-2 Hardware EIP-712' : ''}.`;

  $('invalidate-label').textContent = txLock
    ? 'Revoke All EIP-1271 Signatures (Locked — Preview Only)'
    : `Revoke All EIP-1271 Signatures (Epoch ${session.authEpoch} → ${session.authEpoch + 1n})`;
  $('invalidate-desc').textContent = txLock
    ? 'Requires verified on-chain v2 contracts.'
    : 'Bump on-chain authEpoch to mass-revoke all outstanding Permit2 / order signatures (works even while paused).';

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
    $('rotate-desc').textContent = `48h timelock elapsed. Finalize rotation to ${session.pendingIdCom.slice(0, 14)}...`;
  } else if (hasPendingRot) {
    $('rotate-label').textContent = `Identity Rotation Pending (${formatCountdown(session.rotationUnlocksAt)})`;
    $('rotate-desc').textContent = 'Wait for the 48h timelock to elapse, or cancel below.';
  } else {
    $('rotate-label').textContent = 'Rotate Identity (48h Timelock)';
    $('rotate-desc').textContent = 'Replace your 24-word recovery key without moving funds.';
  }

  $('btn-cancel-upgrade').style.display = !txLock && hasPendingUpg ? 'flex' : 'none';
  if (txLock) {
    $('upgrade-label').textContent = 'Upgrade Validator (Locked — Preview Only)';
    $('upgrade-desc').textContent = 'Requires verified on-chain v2 contracts.';
  } else if (hasPendingUpg && session.validatorUpgradeUnlocksAt <= nowSec) {
    $('upgrade-label').textContent = 'Confirm Validator Upgrade (Ready)';
    $('upgrade-desc').textContent = `Finalize upgrade to validator ${session.pendingValidator.slice(0, 14)}...`;
  } else if (hasPendingUpg) {
    $('upgrade-label').textContent = `Validator Upgrade Pending (${formatCountdown(session.validatorUpgradeUnlocksAt)})`;
    $('upgrade-desc').textContent = 'Wait for 48h timelock to elapse, or cancel below.';
  } else {
    $('upgrade-label').textContent = 'Upgrade Validator (48h Timelock)';
    $('upgrade-desc').textContent = 'Switch between SPHINCS⁻ C7, True-ZK STARK v2, or a custom IPqValidator.';
  }

  $('btn-cancel-guardian').style.display = !txLock && hasPendingGuard ? 'flex' : 'none';
  if (txLock) {
    $('guardian-label').textContent = '2-of-2 Hardware Guardian (Locked — Preview Only)';
    $('guardian-desc').textContent = 'Requires verified on-chain v2 contracts.';
  } else if (hasPendingGuard && session.guardianUpdateUnlocksAt <= nowSec) {
    const destLabel =
      session.pendingGuardian === ZERO_ADDRESS
        ? 'Pure Post-Quantum (Quantum Sunset)'
        : `${session.pendingGuardian.slice(0, 14)}...`;
    $('guardian-label').textContent = 'Confirm Guardian Update (Ready)';
    $('guardian-desc').textContent = `48h timelock elapsed. Finalize switch to ${destLabel}.`;
  } else if (hasPendingGuard) {
    $('guardian-label').textContent = `Guardian Update Pending (${formatCountdown(session.guardianUpdateUnlocksAt)})`;
    $('guardian-desc').textContent = 'Wait for 48h timelock to elapse, or cancel below.';
  } else {
    $('guardian-label').textContent = isHybrid
      ? 'Manage / Sunset 2-of-2 Hardware Guardian (48h Timelock)'
      : 'Enable 2-of-2 Hardware Guardian (48h Timelock)';
    $('guardian-desc').textContent = isHybrid
      ? 'Rotate hardware ECDSA cosigner or schedule a 48h Quantum Sunset back to Pure PQ.'
      : 'Optionally add a Ledger / MetaMask ECDSA cosigner for 2-of-2 Hybrid defense-in-depth.';
  }

  const ov = getAllEndpointOverrides()[activeChainSlug] || {};
  $<HTMLInputElement>('custom-rpc-input').value = ov.rpc || '';
  $<HTMLInputElement>('custom-bundler-input').value = ov.bundler || '';
  $<HTMLInputElement>('custom-paymaster-input').value = ov.paymaster || '';

  renderContractAddresses();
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
    $('modal-airgap').classList.add('active');
  });
}

function buildFactoryFields(s: VaultSession): { factory?: Address; factoryData?: Hex; initCode: Hex } {
  if (s.deployed) return { initCode: '0x' };
  const isHybrid = s.initialGuardian !== ZERO_ADDRESS;
  const isDefault =
    s.initialValidator.toLowerCase() === V2_CONTRACTS.sphincsC7Validator.toLowerCase();
  const factoryData = isHybrid
    ? encodeFunctionData({
        abi: FACTORY_V2_ABI,
        functionName: 'createHybridAccount',
        args: [s.initialValidator, s.idCom, s.initialGuardian, 0n],
      })
    : isDefault
      ? encodeFunctionData({
          abi: FACTORY_V2_ABI,
          functionName: 'createDefaultAccount',
          args: [s.idCom, 0n],
        })
      : encodeFunctionData({
          abi: FACTORY_V2_ABI,
          functionName: 'createAccount',
          args: [s.initialValidator, s.idCom, 0n],
        });
  return {
    factory: V2_CONTRACTS.factoryV2,
    factoryData,
    initCode: concat([V2_CONTRACTS.factoryV2, factoryData]),
  };
}

async function bundlerRpc<T = any>(method: string, params: unknown[]): Promise<T> {
  const res = await fetch(getBundlerUrl(), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method, params }),
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) {
    const body = await res.text().catch(() => '');
    throw new Error(`Bundler HTTP ${res.status} (${method}): ${body.slice(0, 140)}`);
  }
  const json = (await res.json()) as { result?: T; error?: { message?: string; code?: number; data?: unknown } };
  if (json.error) {
    const detail = json.error.data ? ` (${JSON.stringify(json.error.data).slice(0, 140)})` : '';
    throw new Error(`${json.error.message || 'Bundler RPC error'}${detail}`);
  }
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
  return json.result as T;
}

function parsePaymasterResponse(raw: Record<string, any> | null | undefined, fallbackIsFinal: boolean): PaymasterSponsorship | undefined {
  if (!raw || !raw.paymaster || !isAddress(String(raw.paymaster))) return undefined;
  return {
    paymaster: getAddress(String(raw.paymaster)),
    paymasterData: (raw.paymasterData as Hex) || '0x',
    paymasterVerificationGasLimit:
      raw.paymasterVerificationGasLimit != null ? BigInt(raw.paymasterVerificationGasLimit) : 100_000n,
    paymasterPostOpGasLimit:
      raw.paymasterPostOpGasLimit != null ? BigInt(raw.paymasterPostOpGasLimit) : 50_000n,
    isFinal: raw.isFinal != null ? Boolean(raw.isFinal) : fallbackIsFinal,
  };
}

async function requestPaymasterData(
  unpacked: Record<string, unknown>,
  chainId: number,
  phase: 'stub' | 'final',
): Promise<PaymasterSponsorship | undefined> {
  if (!getPaymasterUrl()) return undefined;
  const method = phase === 'stub' ? 'pm_getPaymasterStubData' : 'pm_getPaymasterData';
  try {
    const res = await paymasterRpc<Record<string, any>>(method, [
      unpacked,
      ENTRY_POINT_V07,
      toHex(chainId),
      {},
    ]);
    return parsePaymasterResponse(res, phase === 'final');
  } catch (err: any) {
    if (err?.code === -32601) {
      const legacy = await paymasterRpc<Record<string, any>>('pm_sponsorUserOperation', [
        unpacked,
        ENTRY_POINT_V07,
      ]);
      return parsePaymasterResponse(legacy, true);
    }
    throw err;
  }
}

async function estimateUserOpGas(callData: Hex): Promise<FeeEstimate> {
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
      // keep safe defaults
    }
  }

  let epNonce = 0n;
  try {
    epNonce = await client.readContract({
      address: ENTRY_POINT_V07,
      abi: ENTRY_POINT_ABI,
      functionName: 'getNonce',
      args: [session.vaultAddress, 0n],
    });
  } catch {
    epNonce = session.zkNonce;
  }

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
          : 6_500_000n,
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

  let stubPaymaster: PaymasterSponsorship | undefined;
  if (getPaymasterUrl()) {
    try {
      stubPaymaster = await requestPaymasterData(unpacked, cfg.id, 'stub');
      if (stubPaymaster) {
        unpacked.paymaster = stubPaymaster.paymaster;
        unpacked.paymasterData = stubPaymaster.paymasterData;
        unpacked.paymasterVerificationGasLimit = toHex(stubPaymaster.paymasterVerificationGasLimit);
        unpacked.paymasterPostOpGasLimit = toHex(stubPaymaster.paymasterPostOpGasLimit);
      }
    } catch {
      // Fall back to non-sponsored preview during background estimation
    }
  }

  try {
    const est = await bundlerRpc<{
      callGasLimit: Hex;
      verificationGasLimit: Hex;
      preVerificationGas: Hex;
    }>('eth_estimateUserOperationGas', [unpacked, ENTRY_POINT_V07]);

    const callGasLimit = (BigInt(est.callGasLimit) * 12n) / 10n;
    const verificationGasLimit = (BigInt(est.verificationGasLimit) * 12n) / 10n;
    const preVerificationGas = (BigInt(est.preVerificationGas) * 115n) / 100n;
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

async function submitVaultUserOp(
  callData: Hex,
  actionTitle: string,
  options: { requiredEthValueWei?: bigint; allowWhilePaused?: boolean } = {},
): Promise<{ txHash?: Hex; userOpHash: Hex }> {
  if (!session) throw new Error('Vault is locked');
  const policy = currentPolicy();
  if (!policy.canSend) {
    throw new Error(policy.blockReason);
  }

  const client = getPublicClient();
  const cfg = getActiveChain();

  // Refresh live on-chain vault state immediately prior to signing (prevents stale zkNonce / authEpoch / guardian)
  showOverlay('Syncing On-Chain State', `Reading fresh nonce, authEpoch & guardian from ${cfg.name}...`);
  const [vaultCode, ethBal] = await Promise.all([
    client.getCode({ address: session.vaultAddress }),
    client.getBalance({ address: session.vaultAddress }),
  ]);
  const isDeployedNow = Boolean(vaultCode && vaultCode !== '0x');
  session.deployed = isDeployedNow;
  if (isDeployedNow) {
    const [freshValidator, freshIdCom, freshGuardian, freshZkNonce, freshAuthEpoch, freshPaused] = await Promise.all([
      client.readContract({ address: session.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'validator' }),
      client.readContract({ address: session.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'idCom' }),
      client.readContract({ address: session.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'guardian' }),
      client.readContract({ address: session.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'zkNonce' }),
      client.readContract({ address: session.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'authEpoch' }),
      client.readContract({ address: session.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'paused' }),
    ]);
    session.activeValidator = getAddress(freshValidator);
    session.idCom = freshIdCom;
    session.activeGuardian = getAddress(freshGuardian);
    session.zkNonce = freshZkNonce;
    session.authEpoch = BigInt(freshAuthEpoch);
    session.paused = freshPaused;
    if (session.activeValidator.toLowerCase() === V2_CONTRACTS.sphincsC7Validator.toLowerCase()) {
      session.scheme = 'sphincs-c7';
    } else if (session.activeValidator.toLowerCase() === V2_CONTRACTS.starkVerifierV2.toLowerCase()) {
      session.scheme = 'stark-v2';
    } else if (session.activeValidator.toLowerCase() === V2_CONTRACTS.pqMultisigValidator.toLowerCase()) {
      session.scheme = 'pq-multisig';
    }
  } else {
    session.activeValidator = session.initialValidator;
    session.activeGuardian = session.initialGuardian;
    session.zkNonce = 0n;
    session.authEpoch = 0n;
    session.paused = false;
  }

  if (session.paused && !options.allowWhilePaused) {
    throw new Error('Vault is currently PAUSED on-chain. Unpause in Settings before submitting this action.');
  }

  showOverlay('Estimating UserOp Gas', `Querying ${cfg.name} RPC & ERC-4337 v0.7 bundler...`);
  const [epNonce, fee] = await Promise.all([
    client.readContract({
      address: ENTRY_POINT_V07,
      abi: ENTRY_POINT_ABI,
      functionName: 'getNonce',
      args: [session.vaultAddress, 0n],
    }),
    estimateUserOpGas(callData),
  ]);

  const { factory, factoryData, initCode } = buildFactoryFields(session);
  let activePaymaster: PaymasterSponsorship | undefined = fee.paymaster;
  if (getPaymasterUrl()) {
    if (!activePaymaster || !activePaymaster.isFinal) {
      showOverlay('Requesting Paymaster Sponsorship', 'Querying configured ERC-7677 paymaster endpoint...');
      const pmUnpacked: Record<string, unknown> = {
        sender: session.vaultAddress,
        nonce: toHex(epNonce),
        callData,
        callGasLimit: toHex(fee.callGasLimit),
        verificationGasLimit: toHex(fee.verificationGasLimit),
        preVerificationGas: toHex(fee.preVerificationGas),
        maxFeePerGas: toHex(fee.maxFeePerGas),
        maxPriorityFeePerGas: toHex(fee.maxPriorityFeePerGas),
        signature: dummySignatureForSession(session, session.activeGuardian !== ZERO_ADDRESS),
      };
      if (factory && factoryData) {
        pmUnpacked.factory = factory;
        pmUnpacked.factoryData = factoryData;
      }
      activePaymaster = await requestPaymasterData(pmUnpacked, cfg.id, 'final');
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
      authEpoch: Number(session.authEpoch),
      zkNonce: Number(session.zkNonce),
      digest: userOpHash,
      summary: actionTitle,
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

  let finalSignature: Hex = auth.signature;
  let finalByteLength = auth.byteLength;
  if (session.activeGuardian !== ZERO_ADDRESS) {
    showOverlay(
      '2-of-2 Hardware Guardian EIP-712 Cosignature',
      `Review & confirm EIP-712 HybridUserOp on your hardware wallet (${session.activeGuardian.slice(0, 10)}...) for ${actionTitle}...`,
    );
    const typedData = buildHybridUserOpTypedData({
      chainId: cfg.id,
      vaultAddress: session.vaultAddress,
      userOpHash,
      zkNonce: session.zkNonce,
      authEpoch: session.authEpoch,
    });
    const ecSig = await signHybridTypedDataWithEip1193(typedData, session.activeGuardian, cfg.id);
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

  const submittedHash = await bundlerRpc<Hex>('eth_sendUserOperation', [unpackedFinal, ENTRY_POINT_V07]);

  showOverlay('Awaiting On-Chain Confirmation', `UserOp ${submittedHash.slice(0, 14)}... accepted by bundler.`);

  for (let i = 0; i < 30; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    try {
      const receipt = await bundlerRpc<{ success?: boolean; receipt?: { transactionHash?: Hex } } | null>(
        'eth_getUserOperationReceipt',
        [submittedHash],
      );
      if (receipt) {
        const txHash = receipt.receipt?.transactionHash;
        if (receipt.success === false) {
          throw new Error(`UserOp reverted on-chain (tx ${txHash || submittedHash})`);
        }
        return { txHash, userOpHash: submittedHash };
      }
    } catch (err) {
      if (err instanceof Error && err.message.includes('reverted on-chain')) throw err;
    }
  }

  return { userOpHash: submittedHash };
}

// ── Send Screen Logic ──────────────────────────────────────

function populateSendAssets() {
  const sel = $<HTMLSelectElement>('send-asset');
  const prev = sel.value;
  sel.textContent = '';
  for (const a of assetBalances) {
    const opt = document.createElement('option');
    opt.value = a.id;
    opt.textContent = currentPolicy().canSend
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
  $('send-inline-error').textContent = '';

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
      const calls = parseBatchCallsJson(rawBatch, session.vaultAddress);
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
      valWei = parseUnits(valRaw, 18);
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
      amountWei = parseUnits(amtRaw, asset.decimals);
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
    if (gen !== sessionGeneration) return;
    lastFeeEstimate = est;
    const ethStr = formatTrimmed(est.totalEstimatedEthWei, 18, 6);
    const usdFee = Number(formatEther(est.totalEstimatedEthWei)) * (usdPrices.ethereum || 0);
    $('fee-estimate').textContent = est.paymaster
      ? 'Sponsored by Paymaster (0 ETH gas)'
      : usdFee > 0
        ? `~${ethStr} ETH (${formatUsd(usdFee)})`
        : `~${ethStr} ETH`;
    $('fee-source').textContent = est.paymaster
      ? 'ERC-7677 Paymaster + Bundler'
      : est.source === 'bundler'
        ? 'Live Bundler Estimate'
        : 'Calibrated v2 Fallback';
  } catch {
    if (gen !== sessionGeneration) return;
    $('fee-estimate').textContent = 'Unavailable';
    $('fee-source').textContent = 'Check RPC/Bundler';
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
      calls = parseBatchCallsJson(rawBatch, session.vaultAddress);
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
      valWei = parseUnits(valRaw, 18);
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

  if (!asset) return;
  if (!isAddress(toRaw)) {
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = 'Enter a valid EVM recipient address (0x...).';
    errBox.appendChild(d);
    return;
  }

  let amountWei: bigint;
  try {
    amountWei = parseUnits(amtRaw, asset.decimals);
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
) {
  const normalized = mnemonic.trim().toLowerCase().replace(/\s+/g, ' ');
  if (!validateMnemonic(normalized, wordlist)) {
    throw new Error('Invalid BIP-39 recovery phrase. Please check all 24 words.');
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
    let vaultAddress = computeCounterfactualVaultAddress(
      initialValidator,
      idCom,
      0n,
      V2_CONTRACTS.factoryV2,
      normalizedGuardian,
    );

    // Only query alternate deployed vault when active chain is already verified
    if (activeReadiness.status === 'verified' && activeReadiness.schemeVerified['stark-v2'] && scheme === 'sphincs-c7') {
      const client = getPublicClient();
      const primaryCode = await client.getCode({ address: vaultAddress }).catch(() => '0x');
      if (!primaryCode || primaryCode === '0x') {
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
    resetIdleTimer();
    await Promise.all([fetchUsdPrices(), refreshVaultState()]);

    if (refreshInterval) window.clearInterval(refreshInterval);
    refreshInterval = window.setInterval(() => {
      if (session) void refreshVaultState();
    }, 30_000);
  } catch (err) {
    hideOverlay();
    throw err;
  }
}

async function openWatchOnlyVault(params: {
  scheme: 'sphincs-c7' | 'pq-multisig';
  idCom: Hex;
  guardian: Address;
  multisig?: { threshold: number; sortedSigners: Hex[] };
}) {
  const gen = ++sessionGeneration;
  try {
    await callWorker('lock');
  } catch {
    // ignore
  }
  if (gen !== sessionGeneration) return;

  const initialValidator = validatorForScheme(params.scheme);
  const vaultAddress = computeCounterfactualVaultAddress(
    initialValidator,
    params.idCom,
    0n,
    V2_CONTRACTS.factoryV2,
    params.guardian,
  );

  session = {
    scheme: params.scheme,
    watchOnly: true,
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
  resetIdleTimer();
  await Promise.all([fetchUsdPrices(), refreshVaultState()]);
  if (refreshInterval) window.clearInterval(refreshInterval);
  refreshInterval = window.setInterval(() => {
    if (session) void refreshVaultState();
  }, 30_000);
}

async function lockVault(notice?: string) {
  sessionGeneration++;
  session = null;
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
  $('vault-addr-display').textContent = 'Locked';
  $('receive-addr').textContent = 'Locked';
  $<HTMLTextAreaElement>('import-mnemonic').value = '';
  $<HTMLTextAreaElement>('rotate-mnemonic-input').value = '';
  $<HTMLTextAreaElement>('eip1271-input').value = '';
  $<HTMLTextAreaElement>('eip1271-sig-out').value = '';
  $<HTMLInputElement>('eip1271-digest-out').value = '';
  $('eip1271-result-wrap').style.display = 'none';
  $('modal-eip1271').classList.remove('active');
  $<HTMLInputElement>('watch-idcom-input').value = '';
  $<HTMLTextAreaElement>('watch-ms-signers').value = '';
  $<HTMLTextAreaElement>('batch-json-input').value = '';
  $<HTMLTextAreaElement>('airgap-req-out').value = '';
  $<HTMLTextAreaElement>('airgap-sig-input').value = '';
  $('modal-airgap').classList.remove('active');
  if (airgapPending) {
    airgapPending.reject(new Error('Vault locked.'));
    airgapPending = null;
  }
  try {
    await callWorker('lock');
  } catch {
    // ignore
  }
  showScreen('onboard');
  applyReadinessToUi();
  showToast('info', notice || 'Vault locked. All secret keys zeroized in Web Worker memory.');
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
  $('eip1271-result-wrap').style.display = 'none';
  $<HTMLTextAreaElement>('eip1271-sig-out').value = '';
  $<HTMLInputElement>('eip1271-digest-out').value = '';
  $('modal-eip1271').classList.add('active');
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

  const raw = $<HTMLTextAreaElement>('eip1271-input').value.trim();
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
    showOverlay('Syncing EIP-1271 State', `Reading fresh guardian, authEpoch & pause state on ${cfg.name}...`);
    const code = await client.getCode({ address: session.vaultAddress });
    const isDeployedNow = Boolean(code && code !== '0x');
    session.deployed = isDeployedNow;
    if (isDeployedNow) {
      const [freshValidator, freshGuardian, freshAuthEpoch, freshPaused] = await Promise.all([
        client.readContract({ address: session.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'validator' }),
        client.readContract({ address: session.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'guardian' }),
        client.readContract({ address: session.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'authEpoch' }),
        client.readContract({ address: session.vaultAddress, abi: ACCOUNT_V2_ABI, functionName: 'paused' }),
      ]);
      session.activeValidator = getAddress(freshValidator);
      session.activeGuardian = getAddress(freshGuardian);
      session.authEpoch = BigInt(freshAuthEpoch);
      session.paused = freshPaused;
      if (session.activeValidator.toLowerCase() === V2_CONTRACTS.sphincsC7Validator.toLowerCase()) {
        session.scheme = 'sphincs-c7';
      } else if (session.activeValidator.toLowerCase() === V2_CONTRACTS.starkVerifierV2.toLowerCase()) {
        session.scheme = 'stark-v2';
      } else if (session.activeValidator.toLowerCase() === V2_CONTRACTS.pqMultisigValidator.toLowerCase()) {
        session.scheme = 'pq-multisig';
      }
    }

    if (session.paused) {
      throw new Error('Vault is PAUSED on-chain: ZkAceAccountV2.isValidSignature rejects all signatures while paused.');
    }

    const digest: Hex = /^0x[0-9a-fA-F]{64}$/.test(raw) ? (raw as Hex) : hashMessage(raw);
    const scopedDigest = computePqEip1271Message(session.activeGuardian, session.authEpoch, digest);

    let res: { signature: Hex; byteLength: number; elapsedMs: number };
    if (session.watchOnly || session.scheme === 'pq-multisig') {
      const reqPayload: Record<string, unknown> = {
        schema: 'zkace-signing-request/2',
        kind: 'eip1271',
        chainId: cfg.id,
        vaultAddress: session.vaultAddress,
        guardian: session.activeGuardian,
        authEpoch: Number(session.authEpoch),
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

    let finalSig: Hex = res.signature;
    let totalBytes = res.byteLength;
    if (session.activeGuardian !== ZERO_ADDRESS) {
      showOverlay(
        '2-of-2 Hardware Guardian EIP-712 Cosignature',
        `Confirm EIP-712 HybridEip1271 on your hardware wallet (${session.activeGuardian.slice(0, 10)}...)...`,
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
        verifySummary = `Warning: on-chain isValidSignature returned ${magic} (expected 0x1626ba7e).`;
        verifyClass = 'alert alert-error';
      }
    }

    hideOverlay();
    const statusEl = $('eip1271-verify-status');
    statusEl.className = verifyClass;
    statusEl.textContent = verifySummary;
    $<HTMLInputElement>('eip1271-digest-out').value = digest;
    $<HTMLTextAreaElement>('eip1271-sig-out').value = finalSig;
    $('eip1271-result-wrap').style.display = 'block';
  } catch (err) {
    hideOverlay();
    const d = document.createElement('div');
    d.className = 'alert alert-error';
    d.textContent = err instanceof Error ? err.message : String(err);
    errEl.appendChild(d);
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
        'Identity rotation confirmed! Lock and re-import using your NEW 24-word recovery phrase.',
        res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
      );
      await refreshVaultState();
    } catch (err) {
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
  $('rotate-modal-error').textContent = '';
  $('modal-rotate').classList.add('active');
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
  updateUpgradeModalFields();
  $('upgrade-modal-error').textContent = '';
  $('modal-upgrade').classList.add('active');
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
    hideOverlay();
    showToast('error', err instanceof Error ? err.message : String(err));
  }
}

function updateUpgradeModalFields() {
  const mode = $<HTMLSelectElement>('upgrade-preset').value;
  const isCustom = mode === 'custom';
  $('upgrade-custom-addr-wrap').style.display = isCustom ? 'block' : 'none';
  $('upgrade-custom-com-wrap').style.display = isCustom ? 'block' : 'none';
  $('upgrade-auto-note').style.display = isCustom ? 'none' : 'block';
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
        '2-of-2 Hardware Guardian update confirmed on-chain!',
        res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
      );
      await refreshVaultState();
    } catch (err) {
      hideOverlay();
      showToast('error', err instanceof Error ? err.message : String(err));
    }
    return;
  }
  if (session.guardianUpdatePending) {
    showToast('warn', `Guardian update timelock still active (${formatCountdown(session.guardianUpdateUnlocksAt)}).`);
    return;
  }
  $<HTMLSelectElement>('guardian-action-select').value =
    session.activeGuardian !== ZERO_ADDRESS ? 'sunset' : 'set';
  $<HTMLInputElement>('guardian-new-addr').value = '';
  $('guardian-modal-error').textContent = '';
  updateGuardianModalFields();
  $('modal-guardian').classList.add('active');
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
    hideOverlay();
    showToast('error', err instanceof Error ? err.message : String(err));
  }
}

// ── Event Wiring ───────────────────────────────────────────

function copyText(text: string, btn: HTMLElement) {
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = 'Copied!';
    window.setTimeout(() => {
      btn.textContent = orig;
    }, 1500);
  });
}

function copySensitiveText(text: string, btn: HTMLElement) {
  navigator.clipboard.writeText(text).then(() => {
    const orig = btn.textContent;
    btn.textContent = 'Copied (clears 45s)';
    window.setTimeout(() => {
      btn.textContent = orig;
    }, 2500);
    if (clipboardClearTimer) window.clearTimeout(clipboardClearTimer);
    clipboardClearTimer = window.setTimeout(() => {
      navigator.clipboard.writeText('').catch(() => {});
      clipboardClearTimer = null;
    }, CLIPBOARD_CLEAR_MS);
  });
}

function wireEvents() {
  const chainSel = $<HTMLSelectElement>('chain-select');
  chainSel.value = activeChainSlug;
  chainSel.addEventListener('change', async () => {
    activeChainSlug = chainSel.value as ChainConfig['slug'];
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
        showToast('info', `Connected hardware guardian ${addr.slice(0, 10)}...${addr.slice(-6)}.`);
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
    $('modal-airgap').classList.remove('active');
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
      await airgapPending.validate(sigHex);
      const pending = airgapPending;
      airgapPending = null;
      $('modal-airgap').classList.remove('active');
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
        showToast('error', 'Enter or connect a valid non-zero 2-of-2 hardware guardian address first.');
        showScreen('onboard');
        return;
      }
      guardianAddr = getAddress(raw);
    }
    const phrase = pendingCreateMnemonic;
    pendingCreateMnemonic = null;
    $('mnemonic-display').textContent = '';
    try {
      await unlockWithMnemonic(phrase, selectedScheme, guardianAddr);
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
      await unlockWithMnemonic(phrase, scheme, guardianAddr);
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
    if (!asset.tokenAddress) {
      const reserve = lastFeeEstimate ? (lastFeeEstimate.totalEstimatedEthWei * 12n) / 10n : 200_000_000_000_000n;
      maxWei = asset.balance > reserve ? asset.balance - reserve : 0n;
    }
    $<HTMLInputElement>('send-amount').value = formatTrimmed(maxWei, asset.decimals, Math.min(asset.decimals, 8));
    updateSendUsdPreview();
    scheduleFeeEstimate();
  });

  $('btn-authorize').addEventListener('click', () => void handleSendSubmit());

  $('btn-pause').addEventListener('click', () => void handlePauseToggle());
  $('btn-sign-eip1271').addEventListener('click', () => void handleSignEip1271Click());
  $('btn-eip1271-close').addEventListener('click', () => {
    $('modal-eip1271').classList.remove('active');
  });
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
    $('modal-guardian').classList.remove('active');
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
        d.textContent = 'Enter or connect a valid non-zero hardware guardian address.';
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
    if (targetGuardian !== ZERO_ADDRESS) {
      try {
        const gCode = await getPublicClient().getCode({ address: targetGuardian });
        if (gCode && gCode !== '0x' && !gCode.toLowerCase().startsWith('0xef0100')) {
          const d = document.createElement('div');
          d.className = 'alert alert-error';
          d.textContent =
            'Selected address has smart-contract bytecode (not an EOA or EIP-7702 delegated EOA). ' +
            '2-of-2 Hybrid guardian uses ECDSA ecrecover and requires an EOA/hardware key.';
          errEl.appendChild(d);
          return;
        }
      } catch {
        // non-fatal RPC lookup error
      }
    }
    try {
      $('modal-guardian').classList.remove('active');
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
          : '2-of-2 Hardware Guardian update proposed! 48-hour timelock started.',
        res.txHash ? { href: `${getActiveChain().explorerUrl}/tx/${res.txHash}`, label: 'View Tx ↗' } : undefined,
      );
      await refreshVaultState();
    } catch (err) {
      hideOverlay();
      showToast('error', err instanceof Error ? err.message : String(err));
    }
  });

  $('btn-rotate-gen').addEventListener('click', () => {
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
    $('modal-rotate').classList.remove('active');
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
      d.textContent = 'Confirm you have backed up the NEW recovery phrase before proposing rotation.';
      errEl.appendChild(d);
      return;
    }
    if (!validateMnemonic(phrase, wordlist)) {
      const d = document.createElement('div');
      d.className = 'alert alert-error';
      d.textContent = 'Invalid BIP-39 24-word recovery phrase.';
      errEl.appendChild(d);
      return;
    }
    try {
      $('modal-rotate').classList.remove('active');
      showOverlay('Deriving New Commitment', 'Computing new post-quantum commitment inside Web Worker...');
      const { commitment } = await callWorker<{ commitment: Hex }>('deriveNewCommitment', {
        mnemonic: phrase,
        scheme: session.scheme,
      });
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
      hideOverlay();
      showToast('error', err instanceof Error ? err.message : String(err));
    }
  });

  $('upgrade-preset').addEventListener('change', updateUpgradeModalFields);
  $('btn-upgrade-cancel-modal').addEventListener('click', () => {
    $('modal-upgrade').classList.remove('active');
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

    try {
      let targetValidator: Address;
      let targetCom: Hex;

      if (mode === 'custom') {
        const addrRaw = $<HTMLInputElement>('upgrade-custom-addr').value.trim();
        const comRaw = $<HTMLInputElement>('upgrade-custom-com').value.trim();
        if (!isAddress(addrRaw)) throw new Error('Enter a valid IPqValidator contract address.');
        if (!/^0x[0-9a-fA-F]{64}$/.test(comRaw)) throw new Error('Commitment must be a 32-byte 0x-prefixed hex value.');
        targetValidator = getAddress(addrRaw);
        targetCom = comRaw as Hex;
      } else if (mode === 'sphincs-c7') {
        targetValidator = V2_CONTRACTS.sphincsC7Validator;
        targetCom = session.sphincsCom;
      } else {
        targetValidator = V2_CONTRACTS.starkVerifierV2;
        if (!session.starkCom) {
          showOverlay('Deriving STARK v2 Commitment', 'Computing Poseidon2 commitment inside Web Worker...');
          const res = await callWorker<{ starkCom: Hex }>('computeStarkCommitment');
          session.starkCom = res.starkCom;
        }
        targetCom = session.starkCom;
      }

      $('modal-upgrade').classList.remove('active');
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
      hideOverlay();
      showToast('error', err instanceof Error ? err.message : String(err));
    }
  });

  $('btn-save-rpc').addEventListener('click', async () => {
    const rawRpc = $<HTMLInputElement>('custom-rpc-input').value.trim();
    const rawBundler = $<HTMLInputElement>('custom-bundler-input').value.trim();
    const rawPaymaster = $<HTMLInputElement>('custom-paymaster-input').value.trim();
    let rpc = '';
    let bundler = '';
    let paymaster = '';
    try {
      rpc = validateEndpointUrl(rawRpc);
      bundler = validateEndpointUrl(rawBundler);
      paymaster = validateEndpointUrl(rawPaymaster);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
      return;
    }
    const all = getAllEndpointOverrides();
    all[activeChainSlug] = {
      ...(rpc ? { rpc } : {}),
      ...(bundler ? { bundler } : {}),
      ...(paymaster ? { paymaster } : {}),
    };
    try {
      localStorage.setItem(ENDPOINTS_STORAGE_KEY, JSON.stringify(all));
    } catch {
      // ignore
    }
    showToast('info', `Updated endpoints for ${getActiveChain().name}. Re-verifying contract bytecode...`);
    if (session) await refreshVaultState();
    else await runChainReadinessCheck();
  });

  $('btn-reset-rpc').addEventListener('click', async () => {
    const all = getAllEndpointOverrides();
    delete all[activeChainSlug];
    try {
      localStorage.setItem(ENDPOINTS_STORAGE_KEY, JSON.stringify(all));
    } catch {
      // ignore
    }
    $<HTMLInputElement>('custom-rpc-input').value = '';
    $<HTMLInputElement>('custom-bundler-input').value = '';
    $<HTMLInputElement>('custom-paymaster-input').value = '';
    showToast('info', `Reset ${getActiveChain().name} to default public RPC & Pimlico bundler.`);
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
applyReadinessToUi();
void runChainReadinessCheck();
void callWorker('warmup').catch(() => {});
