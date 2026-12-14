// ZK-ACE v2 — Safe & Protocol Quantum X-Ray Scanner (100% Read-Only Client-Side ES Module)
// Zero wallet access, zero private keys, zero transactions, strict DOM-node rendering only, zero third-party deps.

export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
export const SENTINEL_MODULES = '0x0000000000000000000000000000000000000001';

// Deterministic ZK-ACE v2 universal CREATE2 contracts (Pre-Audit / Mainnet Deploy Pending)
export const ZK_ACE_V2 = {
  sphincsC7Validator: '0x5509c61adFE7Fe3af7086a8cc3f62189650E1f09',
  pqMultisigValidator: '0xa56De45004c9b331D61ef9b467BB8703321c0488',
  safeGuard: '0x16EAb710228C84051Bb1edA6d6E683DFC4A7794D',
};

export const EXPECTED_CODE_HASHES = {
  sphincsC7Validator: '0x0d6e4cc1666517f9c4d8debb13935e9ee2cf282a083884064bc8359d654b5b02',
  pqMultisigValidator: '0x2bf4f66edea320e5674a3352e3be1b3fcf8ab47e731a7f83f760e165153ebc10',
  safeGuard: '0xe711bfec738d91203d2533dbbb8dc2ef97b1ead367c24f54fc743d60888f7bf0',
};

// Zero-dependency pure-JS Ethereum Keccak-256 (0x01 padding, 136B rate) for runtime bytecode verification.
const MASK64 = 0xffffffffffffffffn;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

function rotl64(x, n) {
  return n === 0n ? x : ((x << n) | (x >> (64n - n))) & MASK64;
}

function keccakF1600(st) {
  const C = new Array(5);
  const B = new Array(25);
  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      C[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const d = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1n);
      for (let y = 0; y < 25; y += 5) st[x + y] ^= d;
    }
    let current = st[1];
    let x = 1;
    let y = 0;
    for (let t = 0; t < 24; t++) {
      const nx = y;
      const ny = (2 * x + 3 * y) % 5;
      const next = st[nx + 5 * ny];
      st[nx + 5 * ny] = rotl64(current, BigInt((((t + 1) * (t + 2)) / 2) % 64));
      current = next;
      x = nx;
      y = ny;
    }
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) B[i] = st[j + i];
      for (let i = 0; i < 5; i++) st[j + i] = B[i] ^ ((~B[(i + 1) % 5] & MASK64) & B[(i + 2) % 5]);
    }
    st[0] ^= KECCAK_RC[round];
  }
}

export function keccak256Hex(hexData) {
  if (typeof hexData !== 'string' || !/^0x([0-9a-f]{2})*$/i.test(hexData)) {
    throw new Error('Expected 0x-prefixed even-length hex bytes.');
  }
  const len = (hexData.length - 2) / 2;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = parseInt(hexData.slice(2 + i * 2, 4 + i * 2), 16);
  }
  const rate = 136;
  const st = new Array(25).fill(0n);
  let off = 0;
  while (off + rate <= bytes.length) {
    for (let lane = 0; lane < 17; lane++) {
      let w = 0n;
      for (let b = 0; b < 8; b++) w |= BigInt(bytes[off + lane * 8 + b]) << BigInt(b * 8);
      st[lane] ^= w;
    }
    keccakF1600(st);
    off += rate;
  }
  const block = new Uint8Array(rate);
  block.set(bytes.subarray(off));
  block[bytes.length - off] ^= 0x01;
  block[rate - 1] ^= 0x80;
  for (let lane = 0; lane < 17; lane++) {
    let w = 0n;
    for (let b = 0; b < 8; b++) w |= BigInt(block[lane * 8 + b]) << BigInt(b * 8);
    st[lane] ^= w;
  }
  keccakF1600(st);
  let out = '0x';
  for (let lane = 0; lane < 4; lane++) {
    const w = st[lane];
    for (let b = 0; b < 8; b++) {
      out += Number((w >> BigInt(b * 8)) & 0xffn).toString(16).padStart(2, '0');
    }
  }
  return out;
}

export const SLOTS = {
  SAFE_SINGLETON: '0x0000000000000000000000000000000000000000000000000000000000000000',
  SAFE_GUARD: '0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8',
  SAFE_FALLBACK: '0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5',
  ERC1967_IMPL: '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc',
  ERC1967_ADMIN: '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103',
};

export const SELECTORS = {
  getOwners: '0xa0e67e2b',
  getThreshold: '0xe75235b8',
  nonce: '0xaffed0e0',
  VERSION: '0xffa1ad74',
  getModulesPaginated: '0xcc2f8452',
  guardConfigs: '0xfce89878',
  setGuard: '0xe19a9dd9',
  owner: '0x8da5cb5b',
};

export const CHAINS = {
  ethereum: { id: 1, name: 'Ethereum Mainnet', rpc: 'https://ethereum-rpc.publicnode.com' },
  arbitrum: { id: 42161, name: 'Arbitrum One', rpc: 'https://arb1.arbitrum.io/rpc' },
  base: { id: 8453, name: 'Base', rpc: 'https://mainnet.base.org' },
  optimism: { id: 10, name: 'OP Mainnet', rpc: 'https://mainnet.optimism.io' },
};

export function isValidAddress(addr) {
  return typeof addr === 'string' && /^0x[0-9a-fA-F]{40}$/.test(addr.trim());
}

export function normalizeAddress(addr) {
  return addr.trim().toLowerCase();
}

export function validateRpcUrl(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('Custom RPC URL is malformed.');
  }
  const isLocal = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  if (parsed.username || parsed.password || parsed.hash) throw new Error('Use an RPC URL without credentials or fragments.');
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocal)) {
    throw new Error('Custom RPC must use https:// (or http://localhost / 127.0.0.1 for local forks).');
  }
  return parsed.toString();
}

export function padAddress32(addr) {
  return normalizeAddress(addr).slice(2).padStart(64, '0');
}

export function extractAddressFromSlot(hexWord) {
  if (!hexWord || typeof hexWord !== 'string' || !hexWord.startsWith('0x')) return ZERO_ADDRESS;
  const clean = hexWord.slice(2).padStart(64, '0');
  if (clean.length < 64) return ZERO_ADDRESS;
  return `0x${clean.slice(24, 64).toLowerCase()}`;
}

export function decodeUint256(hexData) {
  if (!hexData || hexData === '0x' || hexData.length < 66) return null;
  return BigInt(hexData.slice(0, 66));
}

export function decodeAddressArray(hexData) {
  if (!hexData || !hexData.startsWith('0x') || hexData.length < 130) return null;
  const body = hexData.slice(2);
  const offsetBytes = Number(BigInt(`0x${body.slice(0, 64)}`));
  const offsetHex = offsetBytes * 2;
  if (!Number.isSafeInteger(offsetHex) || offsetHex + 64 > body.length) return null;
  const count = Number(BigInt(`0x${body.slice(offsetHex, offsetHex + 64)}`));
  if (!Number.isSafeInteger(count) || count < 0 || count > 256) return null;
  const out = [];
  let cursor = offsetHex + 64;
  for (let i = 0; i < count; i++) {
    if (cursor + 64 > body.length) return null;
    const word = body.slice(cursor, cursor + 64);
    if (!/^0{24}/.test(word)) return null;
    out.push(`0x${word.slice(24, 64).toLowerCase()}`);
    cursor += 64;
  }
  return out;
}

export function decodeString(hexData) {
  if (!hexData || !hexData.startsWith('0x') || hexData.length < 130) return null;
  const body = hexData.slice(2);
  const offsetBytes = Number(BigInt(`0x${body.slice(0, 64)}`));
  const offsetHex = offsetBytes * 2;
  if (!Number.isSafeInteger(offsetHex) || offsetHex + 64 > body.length) return null;
  const byteLen = Number(BigInt(`0x${body.slice(offsetHex, offsetHex + 64)}`));
  if (!Number.isSafeInteger(byteLen) || byteLen < 0 || byteLen > 256) return null;
  const start = offsetHex + 64;
  const end = start + byteLen * 2;
  if (end > body.length) return null;
  const bytes = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    bytes[i] = parseInt(body.slice(start + i * 2, start + i * 2 + 2), 16);
  }
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  return /[^\x20-\x7e]/.test(text) ? null : text;
}

export function decodeSafeGuardConfig(hexData) {
  // Returns (address validator, uint64 pqEpoch, bool active, bytes32 idCom) = 4 * 32 bytes
  if (!hexData || !hexData.startsWith('0x') || hexData.length < 2 + 256) return null;
  const body = hexData.slice(2);
  const validator = `0x${body.slice(24, 64).toLowerCase()}`;
  const pqEpoch = BigInt(`0x${body.slice(64, 128)}`);
  if (pqEpoch >= (1n << 64n) || BigInt('0x' + body.slice(128, 192)) > 1n || !/^0{24}/.test(body)) return null;
  const active = BigInt(`0x${body.slice(128, 192)}`) !== 0n;
  const idCom = `0x${body.slice(192, 256).toLowerCase()}`;
  return { validator, pqEpoch: pqEpoch.toString(), active, idCom };
}

export function formatEthWei(weiBigInt) {
  const whole = weiBigInt / 1000000000000000000n;
  const frac = (weiBigInt % 1000000000000000000n).toString().padStart(18, '0').slice(0, 4);
  return `${whole}.${frac} ETH`;
}

export function assessQuantumReadiness(report) {
  const findings = [];
  let grade = 'C';
  let headline = 'Standard EVM Account — No Post-Quantum Defense Detected';

  if (report.kind === 'eoa' || report.kind === 'eip7702-eoa') {
    const indicated = report.txCount > 0 || report.kind === 'eip7702-eoa';
    grade = indicated ? 'F' : 'C';
    headline = indicated ? 'EOA signature activity indicated' : 'No nonce activity observed on this chain';
    findings.push({
      severity: indicated ? 'high' : 'info',
      title: 'Account nonce ' + report.txCount,
      detail: 'A nonce is a heuristic. This scan cannot establish whether a public key is hidden or how many transactions an account sent. Signatures may exist on other chains, in Safe transactions or off-chain.',
    });
    if (report.kind === 'eip7702-eoa') {
      findings.push({ severity: 'high', title: 'EIP-7702 delegated account', detail: 'Delegate ' + report.eip7702Delegate + '. Authorizations can also change the nonce.' });
    }
    return { grade, headline, findings };
  }

  if (report.kind === 'safe') {
    const safe = report.safe;
    const exposedCount = safe.owners.filter((o) => o.pubkeyExposed).length;
    const contractOwners = safe.owners.filter((o) => o.isContract).length;
    const attached = safe.guard?.toLowerCase() === ZK_ACE_V2.safeGuard.toLowerCase();
    const cfg = safe.zkAceGuardConfig;
    const knownValidator = [ZK_ACE_V2.sphincsC7Validator, ZK_ACE_V2.pqMultisigValidator]
      .some(addr => addr.toLowerCase() === cfg?.validator?.toLowerCase());
    const hasZkAceGuard = attached && cfg?.active === true && knownValidator;
    const hasModules = safe.modules.length > 0;
    const versionKnown = isTargetSafeVersion(safe.version);
    if (!versionKnown) findings.push({
      severity: 'high', title: 'Unrecognized Safe version',
      detail: 'Check the singleton and transaction hook independently. Only Safe 1.3.x, 1.4.x and 1.5.x are targeted.',
    });
    const usesMultisig = cfg?.validator?.toLowerCase() === ZK_ACE_V2.pqMultisigValidator.toLowerCase();
    // The multisig wrapper delegates C7 verification. Its runtime only pins
    // the inner address, so check that runtime independently too.
    const codeMismatch = attached && (safe.guardCodeVerified === false || safe.validatorCodeVerified === false ||
      (usesMultisig && safe.baseValidatorCodeVerified === false));
    const codeVerified = safe.guardCodeVerified === true && safe.validatorCodeVerified === true &&
      (!usesMultisig || safe.baseValidatorCodeVerified === true);

    if (codeMismatch) {
      findings.push({
        severity: 'critical',
        title: 'CRITICAL: Guard or Validator Runtime Bytecode Mismatch',
        detail:
          'On-chain bytecode at the expected ZkAceSafeGuard or validator address does NOT match the verified ZK-ACE v2 runtime codehash. Do NOT trust this configuration.',
      });
    } else if (hasZkAceGuard && codeVerified) {
      findings.push({
        severity: 'pass',
        title: 'Verified ZkAceSafeGuard & PQ Validator Runtime Bytecode Active',
        detail:
          'Validator ' + cfg.validator + ', epoch ' + cfg.pqEpoch +
          '. The Guard and required validator bytecode matched the local reference hashes. Safe singleton code and module behavior remain unverified.',
      });
    } else if (hasZkAceGuard) {
      findings.push({
        severity: 'info',
        title: 'RPC reports an active ZK-ACE guard configuration (code unverified)',
        detail:
          'Validator ' + cfg.validator + ', epoch ' + cfg.pqEpoch +
          '. Runtime bytecode verification was not available for this snapshot; grade is capped below A+ until bytecode matches.',
      });
    } else if (attached) {
      findings.push({
        severity: 'high', title: 'Guard configuration needs review',
        detail: !cfg ? 'Configuration unavailable.' : !cfg.active ? 'Attached but inactive.' : 'Unrecognized validator address.',
      });
    } else if (safe.guard !== ZERO_ADDRESS) {
      findings.push({ severity: 'info', title: 'Custom guard', detail: 'This scanner does not assess the guard at ' + safe.guard });
    } else {
      findings.push({ severity: 'info', title: 'No transaction guard in the standard slot', detail: 'Review the owner and module configuration separately.' });
    }

    if (exposedCount >= safe.threshold) {
      findings.push({
        severity: hasZkAceGuard ? 'info' : 'critical',
        title: 'Owner nonce activity meets the threshold',
        detail: exposedCount + ' owner(s) have nonzero nonces or delegation. The threshold is ' + safe.threshold + '. This is an indicator, not an inventory of signatures.',
      });
    } else {
      findings.push({
        severity: exposedCount ? 'high' : 'info',
        title: 'Owner activity below threshold',
        detail: exposedCount + ' owner(s) show activity. Contract owners (' + contractOwners + '), Safe signatures, other chains and off-chain signatures require separate review.',
      });
    }

    if (hasModules) {
      findings.push({
        severity: 'critical',
        title: `Module Bypass Review: ${safe.modules.length} Enabled Module(s) Detected`,
        detail: `Modules (${safe.modules.join(', ')}) can invoke Safe.execTransactionFromModule, which BYPASSES ITransactionGuard on Safe v1.3.0 & v1.4.1! Audit or disable legacy ECDSA-controlled modules before relying on a TransactionGuard for post-quantum security.`,
      });
    } else if (safe.modulesComplete === true) {
      findings.push({
        severity: 'info',
        title: 'No enabled modules reported',
        detail: 'The module list was empty at the time of the query.',
      });
    }

    if (safe.modulesComplete !== true) {
      findings.push({ severity: 'high', title: 'Incomplete module list', detail: 'The RPC did not return all pages. The reported count is a lower bound.' });
    }
    if (codeMismatch) {
      grade = 'F';
      headline = 'Guard or validator runtime bytecode mismatch detected';
    } else if (safe.modulesComplete !== true || (attached && !cfg) || !safe.guard) {
      grade = 'Incomplete';
      headline = 'Missing Safe configuration data';
    } else if (!versionKnown || !/^\d+$/.test(safe.nonce)) {
      grade = 'Incomplete';
      headline = 'Safe version or nonce needs independent verification';
    } else if (hasZkAceGuard && codeVerified && !hasModules) {
      grade = 'A+';
      headline = 'Verified ZkAceSafeGuard & validator bytecode active with zero enabled modules';
    } else if (hasZkAceGuard && !hasModules) {
      grade = 'B';
      headline = 'Active guard reported with no modules (runtime bytecode unverified)';
    } else if (hasZkAceGuard && hasModules) {
      grade = 'D';
      headline = 'Enabled modules require separate review';
    } else if (exposedCount >= safe.threshold) {
      grade = 'F';
      headline = 'Owner activity meets threshold. Review the signing policy.';
    } else if (hasModules || exposedCount > 0) {
      grade = 'D';
      headline = 'Review owner activity and enabled modules';
    } else {
      grade = 'C';
      headline = 'No recognized active ZK-ACE configuration';
    }

    return { grade, headline, findings };
  }

  if (report.kind === 'erc1967-proxy') {
    const adminRep = report.proxy.adminReport;
    findings.push({
      severity: 'info',
      title: `ERC-1967 Upgradeable Proxy Detected`,
      detail: `Implementation: ${report.proxy.implementation} | Admin: ${report.proxy.admin}`,
    });
    if (adminRep) {
      const sub = assessQuantumReadiness(adminRep);
      // Only the admin was assessed. A proxy does not itself qualify for the Safe badge.
      grade = sub.grade === 'A+' ? 'B' : sub.grade;
      headline = 'Admin assessment ' + sub.grade + ' · Proxy implementation unverified';
      for (const f of sub.findings) {
        findings.push({
          severity: f.severity,
          title: `[Proxy Admin] ${f.title}`,
          detail: f.detail,
        });
      }
    } else if (report.proxy.admin !== ZERO_ADDRESS) {
      grade = 'Incomplete';
      headline = 'ERC-1967 admin was not assessed';
      findings.push({ severity: 'info', title: 'Admin lookup incomplete', detail: 'Read failed or recursion limit reached.' });
    } else {
      grade = 'C';
      headline = 'ERC-1967 Proxy (No Explicit Admin Slot — Check UUPS / Owner ACL)';
      findings.push({
        severity: 'info',
        title: 'EIP-1967 Admin Slot Is Zero (Likely UUPS or Custom Owner)',
        detail: 'Check the implementation contract\'s upgrade authorization (e.g. ownable/timelock/Safe multisig) directly.',
      });
    }
    return { grade, headline, findings };
  }

  // Generic smart contract
  findings.push({
    severity: 'info',
    title: `Smart Contract Detected (${report.codeBytes} bytes)`,
    detail: 'Not a Safe multisig proxy or standard ERC-1967 transparent proxy. If this contract is owned by a Safe multisig or EOA, scan its owner/timelock address directly.',
  });
  if (report.contractOwner && report.contractOwner !== ZERO_ADDRESS) {
    findings.push({
      severity: 'info',
      title: `Ownable owner() Detected: ${report.contractOwner}`,
      detail: 'Scan this owner address to inspect whether upgrade/admin authority is exposed to Shor\'s algorithm.',
    });
  }
  return { grade: 'C', headline: 'Smart Contract (Inspect Owner / Governance Multisig)', findings };
}

export function buildPreviewMigrationPlan(safeAddress, chainId, currentEpoch = null) {
  const nextEpoch = currentEpoch == null || BigInt(currentEpoch) >= (1n << 64n) - 1n
    ? null : (BigInt(currentEpoch) + 1n).toString();
  return {
    status: 'PREVIEW_ONLY_PRE_AUDIT_DO_NOT_BROADCAST_BEFORE_MAINNET_DEPLOY',
    safe: safeAddress,
    chainId,
    zeroAssetMigration: true,
    universalCreate2Contracts: {
      ZkAceSafeGuard: ZK_ACE_V2.safeGuard,
      SphincsC7Validator_1of1: ZK_ACE_V2.sphincsC7Validator,
      PqMultisigValidator_MofN: ZK_ACE_V2.pqMultisigValidator,
    },
    steps: [
      {
        step: 1,
        action: 'Review / disable legacy Safe Modules (if any)',
        reason: 'Safe v1.3.0 & v1.4.1 execTransactionFromModule bypasses TransactionGuard.',
      },
      {
        step: 2,
        action: 'Generate offline SPHINCS- C7 Proof-of-Possession signature (zk-ace-signer)',
        cliCommand: nextEpoch === null ? 'Confirm current guard epoch first.' : `zk-ace-signer sign-request safeguard-pop-epoch${nextEpoch}.json pop-bundle.json`,
      },
      {
        step: 3,
        action: 'Batch Safe transaction: ZkAceSafeGuard.enable(validator, idCom, popSig) + Safe.setGuard(ZkAceSafeGuard)',
        setGuardCalldata: `${SELECTORS.setGuard}${padAddress32(ZK_ACE_V2.safeGuard)}`,
        enableTarget: ZK_ACE_V2.safeGuard,
        safeTarget: safeAddress,
      },
    ],
  };
}

/**
 * Generates a read-only Safe Transaction Builder JSON preview for attaching ZkAceSafeGuard
 * (`Safe.setGuard(ZkAceSafeGuard)`). Strictly preview-only: does not sign, broadcast, or enroll PQ keys.
 */
export function buildSafeTxBuilderPreview(safeAddress, chainId, guardAddress = ZK_ACE_V2.safeGuard) {
  if (!isValidAddress(safeAddress) || normalizeAddress(safeAddress) === ZERO_ADDRESS) {
    throw new Error('Invalid Safe address for Tx Builder preview.');
  }
  if (!Object.values(CHAINS).some(c => String(c.id) === String(chainId))) throw new Error('Unsupported preview chain ID.');
  safeAddress = normalizeAddress(safeAddress);
  if (!isValidAddress(guardAddress) || normalizeAddress(guardAddress) !== ZK_ACE_V2.safeGuard.toLowerCase()) throw new Error('Invalid guard address for Tx Builder preview.');
  return {
    version: '1.0',
    chainId: String(chainId),
    createdAt: Date.now(),
    meta: {
      name: 'ZK-ACE v2 Safe Guard Preview (Pre-Audit — Do NOT Execute Before Mainnet Audit & Deploy)',
      description: 'PREVIEW_ONLY_PRE_AUDIT. Do not execute. One setGuard call only. No enrollment or proof of possession. An inactive guard passes transactions through. An existing enrollment may take effect immediately.',
      txBuilderVersion: '1.16.5',
      createdFromSafeAddress: safeAddress,
      createdFromOwnerAddress: '',
    },
    transactions: [
      {
        to: safeAddress,
        value: '0',
        data: `${SELECTORS.setGuard}${padAddress32(guardAddress)}`,
        contractMethod: null,
        contractInputsValues: null,
      },
    ],
  };
}

function isTargetSafeVersion(version) {
  return typeof version === 'string' && /^1\.[345]\.\d+(?:\+L2)?$/i.test(version);
}

function migrationReview(report) {
  const s = report.safe;
  const reasons = [];
  if (!isTargetSafeVersion(s.version)) reasons.push('Confirm version and transaction hook support.');
  if (!/^\d+$/.test(s.nonce)) reasons.push('Safe nonce unavailable. Repeat the scan.');
  if (!s.modulesComplete || s.modules.length) reasons.push('Resolve missing module pages or review enabled modules first.');
  if (s.guard !== ZERO_ADDRESS) reasons.push(s.guard === ZK_ACE_V2.safeGuard.toLowerCase()
    ? 'This Guard is already attached. Check its enrollment and runtime results.'
    : 'An existing guard would be replaced. Review the incumbent policy.');
  if (s.zkAceGuardConfig?.active) reasons.push('An existing enrollment can take effect immediately.');
  if (!report.example && s.guard === ZERO_ADDRESS && s.guardCodeVerified !== true) {
    reasons.push('The predicted Guard runtime has not been matched on this chain.');
  }
  if (s.zkAceGuardConfig == null) reasons.push('Guard enrollment state is unavailable on this network.');
  if (s.zkAceGuardConfig?.pqEpoch === String((1n << 64n) - 1n)) reasons.push('Enrollment epoch exhausted.');
  return reasons.length ? { status: 'PREVIEW_ONLY_REVIEW_REQUIRED', reasons }
    : buildPreviewMigrationPlan(report.address, report.chain.chainId, s.zkAceGuardConfig.pqEpoch);
}

// Match an exported example to the state reviewed by both teammates. Block
// height may advance without changing the Safe. This is a comparison, not authentication.
export function builderForReport(report) {
  if (report.kind !== 'safe' || report.chain.chainId !== CHAINS[report.chain.key]?.id) throw new Error('Expected a supported Safe snapshot.');
  const review = migrationReview(report);
  if (review.reasons) throw new Error(review.reasons.join(' '));
  const file = buildSafeTxBuilderPreview(report.address, report.chain.chainId);
  const s = report.safe;
  const state = [report.example ? 'example' : 'rpc', report.chain.chainId, report.address, s.version, s.singleton,
    s.nonce, s.threshold, s.owners.map(owner => owner.address), s.guard, s.fallbackHandler,
    s.modules, s.zkAceGuardConfig.pqEpoch, s.zkAceGuardConfig.validator, s.zkAceGuardConfig.idCom];
  const fingerprint = keccak256Hex('0x' + Array.from(new TextEncoder().encode(JSON.stringify(state)),
    b => b.toString(16).padStart(2, '0')).join(''));
  if (report.example) file.meta.name = 'SYNTHETIC EXAMPLE · ' + file.meta.name;
  file.meta.description += ' ZKAce review v1 · Safe nonce ' + s.nonce + ' · state ' + fingerprint;
  return file;
}

export function compareBuilder(report, candidate) {
  const expected = builderForReport(report);
  if (!candidate || candidate.chainId !== expected.chainId) throw new Error('Wrong network. Compare chain IDs.');
  if (candidate.meta?.createdFromSafeAddress !== expected.meta.createdFromSafeAddress) throw new Error('Different Safe address.');
  if (candidate.meta?.description !== expected.meta.description) throw new Error('Different snapshot. Recheck the Safe nonce, owners and configuration.');
  if (!Number.isSafeInteger(candidate.createdAt) || candidate.createdAt < 0) throw new Error('Invalid creation time.');
  expected.createdAt = candidate.createdAt;
  const same = (a, b) => a === b || (a && b && typeof a === 'object' && typeof b === 'object' &&
    Array.isArray(a) === Array.isArray(b) && Object.keys(a).length === Object.keys(b).length &&
    Object.keys(b).every(k => Object.hasOwn(a, k) && same(a[k], b[k])));
  if (!same(candidate, expected)) throw new Error('File differs from the one-call preview. Check metadata, value, target and calldata.');
  return 'Matches this snapshot. One zero-value call to this Safe sets the predicted Guard. No enrollment, authorization or execution.';
}

export function exampleSafe(scenario = 'review') {
  const address = n => '0x' + n.repeat(40);
  const chain = CHAINS.arbitrum;
  if (!['review', 'incomplete', 'attached', 'changed'].includes(scenario)) throw new Error('Choose a sample scenario.');
  const attached = scenario === 'attached';
  const report = {
    schema: 'zkace-quantum-xray/1', example: scenario, scannedAt: new Date().toISOString(),
    chain: { key: 'arbitrum', name: chain.name, chainId: chain.id },
    address: address('4'), kind: 'safe', balanceEth: '0.0000 ETH',
    safe: {
      version: '1.4.1', threshold: 2, nonce: scenario === 'changed' ? '18' : '17',
      singleton: address('5'), guard: attached ? ZK_ACE_V2.safeGuard.toLowerCase() : ZERO_ADDRESS,
      fallbackHandler: ZERO_ADDRESS, modules: [], modulesComplete: scenario !== 'incomplete',
      owners: ['1','2','3'].map((n, i) => ({ address: address(n), isContract: false, txCount: i, pubkeyExposed: i > 0 })),
      zkAceGuardConfig: { validator: attached ? ZK_ACE_V2.sphincsC7Validator : ZERO_ADDRESS,
        pqEpoch: attached ? '1' : '0', active: attached, idCom: '0x' + (attached ? '12' : '00').repeat(32) },
      guardCodeVerified: null, validatorCodeVerified: null, baseValidatorCodeVerified: null,
    },
  };
  report.assessment = assessQuantumReadiness(report);
  report.migrationPlanPreview = migrationReview(report);
  return report;
}

// Only aggregate fields go into the default team summary. No raw findings,
// addresses, balances, RPC endpoints, owner lists, commitments or signatures.
export function teamSummary(report) {
  const s = report.safe;
  return {
    schema: 'zkace-team-summary/1', source: report.example ? 'example' : 'read-only-rpc',
    chainId: report.chain.chainId, blockNumber: report.blockNumber, kind: report.kind,
    grade: report.assessment.grade, severityCounts: Object.fromEntries(['critical','high','info','pass']
      .map(level => [level, report.assessment.findings.filter(f => f.severity === level).length])),
    ...(s ? { owners: s.owners.length, threshold: s.threshold, modulesSeen: s.modules.length,
      modulesComplete: s.modulesComplete, reviewRequired: Boolean(report.migrationPlanPreview?.reasons) } : {}),
    previewOnly: true,
  };
}

function downloadJson(data, name) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
  const a = el('a', { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function rpcCall(rpcUrl, method, params) {
  const { url, block, signal } = typeof rpcUrl === 'string' ? { url: rpcUrl } : rpcUrl;
  if (block && params.at(-1) === 'latest') params = [...params.slice(0, -1), block];
  const timeout = AbortSignal.timeout(12_000);
  const res = await fetch(url, {
    method: 'POST',
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`RPC HTTP ${res.status}`);
  const data = await res.json();
  if (data.error) throw new Error(`RPC error ${data.error.code}`);
  if (typeof data.result !== 'string' || !/^0x[0-9a-f]*$/i.test(data.result) ||
      (data.result === '0x' && !['eth_getCode', 'eth_call'].includes(method))) {
    throw new Error('Invalid or missing RPC result for ' + method);
  }
  if (['eth_getCode', 'eth_call'].includes(method) && data.result.length % 2 !== 0) {
    throw new Error('Incomplete bytes from ' + method);
  }
  if (method === 'eth_getStorageAt' && data.result.length > 66) throw new Error('Invalid storage word.');
  return data.result;
}

async function safeEthCall(rpcUrl, to, data) {
  try {
    const out = await rpcCall(rpcUrl, 'eth_call', [{ to, data }, 'latest']);
    return out && out !== '0x' ? out : null;
  } catch (error) {
    if (rpcUrl.signal?.aborted) throw error;
    return null;
  }
}

// Both Safe pagination conventions can resume from the last returned module.
// Bound requests and keep partial pages visibly incomplete on any read failure.
export async function readModules(rpcUrl, target) {
  const modules = [];
  let start = SENTINEL_MODULES;
  for (let page = 0; page < 13; page++) {
    const raw = await safeEthCall(rpcUrl, target,
      SELECTORS.getModulesPaginated + padAddress32(start) + '14'.padStart(64, '0'));
    if (!raw || raw.length < 194 || decodeUint256(raw) !== 64n) break;
    const values = decodeAddressArray(raw);
    if (!values || values.length > 20) break;
    const next = extractAddressFromSlot('0x' + raw.slice(66, 130));
    for (const module of values) {
      if (modules.includes(module) || modules.length >= 256) return { modules, modulesComplete: false };
      modules.push(module);
    }
    if (next === SENTINEL_MODULES) return { modules, modulesComplete: true };
    if (!values.length || next === ZERO_ADDRESS) break;
    start = values.at(-1);
  }
  return { modules, modulesComplete: false };
}

function exactCount(hex) {
  const value = BigInt(hex);
  return value > BigInt(Number.MAX_SAFE_INTEGER) ? value.toString() : Number(value);
}

export async function scanTarget({ chainKey, address, customRpc, signal, depth = 0, snapshot }) {
  if (!isValidAddress(address)) {
    throw new Error('Please enter a valid 42-character 0x EVM address.');
  }
  const chain = CHAINS[chainKey];
  if (!Object.hasOwn(CHAINS, chainKey)) throw new Error(`Unknown chain '${chainKey}'.`);
  const rpcUrl = snapshot ?? {
    url: customRpc?.trim() ? validateRpcUrl(customRpc.trim()) : chain.rpc,
    signal,
  };
  // Confirm the selected network before disclosing the address. Every read,
  // including nested proxy and paginated module reads, uses one block number.
  const observedChainId = Number(BigInt(await rpcCall(rpcUrl, 'eth_chainId', [])));
  if (observedChainId !== chain.id) throw new Error('RPC chain ID mismatch. Expected ' + chain.id + ', received ' + observedChainId + '.');
  rpcUrl.block ??= await rpcCall(rpcUrl, 'eth_blockNumber', []);
  const target = normalizeAddress(address);
  const [code, balanceHex, txCountHex] = await Promise.all([
    rpcCall(rpcUrl, 'eth_getCode', [target, 'latest']),
    rpcCall(rpcUrl, 'eth_getBalance', [target, 'latest']),
    rpcCall(rpcUrl, 'eth_getTransactionCount', [target, 'latest']),
  ]);
  const balanceWei = BigInt(balanceHex);
  const txCount = exactCount(txCountHex);
  const codeBytes = code && code !== '0x' ? (code.length - 2) / 2 : 0;

  // Check EOA or EIP-7702 delegated EOA (0xef0100 + 20-byte delegate)
  if (codeBytes === 0 || (codeBytes === 23 && code.toLowerCase().startsWith('0xef0100'))) {
    const is7702 = codeBytes === 23;
    const report = {
      schema: 'zkace-quantum-xray/1',
      scannedAt: new Date().toISOString(),
      blockNumber: BigInt(rpcUrl.block).toString(),
      chain: { key: chainKey, name: chain.name, chainId: observedChainId },
      address: target,
      kind: is7702 ? 'eip7702-eoa' : 'eoa',
      balanceEth: formatEthWei(balanceWei),
      txCount,
      codeBytes,
      ...(is7702 ? { eip7702Delegate: `0x${code.slice(8, 48).toLowerCase()}` } : {}),
    };
    report.assessment = assessQuantumReadiness(report);
    return report;
  }

  // Probe Safe Multisig interface
  const [ownersRaw, threshRaw, nonceRaw, verRaw, guardSlot, fallbackSlot, singletonSlot] =
    await Promise.all([
      safeEthCall(rpcUrl, target, SELECTORS.getOwners),
      safeEthCall(rpcUrl, target, SELECTORS.getThreshold),
      safeEthCall(rpcUrl, target, SELECTORS.nonce),
      safeEthCall(rpcUrl, target, SELECTORS.VERSION),
      rpcCall(rpcUrl, 'eth_getStorageAt', [target, SLOTS.SAFE_GUARD, 'latest']),
      rpcCall(rpcUrl, 'eth_getStorageAt', [target, SLOTS.SAFE_FALLBACK, 'latest']),
      rpcCall(rpcUrl, 'eth_getStorageAt', [target, SLOTS.SAFE_SINGLETON, 'latest']),
    ]);

  const ownersList = decodeUint256(ownersRaw) === 32n ? decodeAddressArray(ownersRaw) : null;
  const threshold = decodeUint256(threshRaw);
  if (ownersList?.length || (threshold !== null && threshold > 0n && (ownersRaw || verRaw))) {
    if (!ownersList?.length || !threshold || new Set(ownersList).size !== ownersList.length ||
        ownersList.some(a => [ZERO_ADDRESS, SENTINEL_MODULES].includes(a))) {
      throw new Error('Incomplete Safe owner or threshold data. Retry using a reliable RPC.');
    }
    const safeNonce = decodeUint256(nonceRaw);
    const version = decodeString(verRaw) || 'unknown';
    if (threshold > BigInt(ownersList.length)) throw new Error('Invalid Safe threshold reported.');
    const { modules, modulesComplete } = await readModules(rpcUrl, target);
    const guard = extractAddressFromSlot(guardSlot);
    const fallbackHandler = extractAddressFromSlot(fallbackSlot);
    const singleton = extractAddressFromSlot(singletonSlot);

    const owners = [];
    for (let i = 0; i < ownersList.length; i += 4) {
      owners.push(...await Promise.all(ownersList.slice(i, i + 4).map(async (ownerAddr) => {
        const [oCode, oTxHex] = await Promise.all([
          rpcCall(rpcUrl, 'eth_getCode', [ownerAddr, 'latest']),
          rpcCall(rpcUrl, 'eth_getTransactionCount', [ownerAddr, 'latest']),
        ]);
        const oBytes = oCode && oCode !== '0x' ? (oCode.length - 2) / 2 : 0;
        const oTxCount = exactCount(oTxHex);
        const isContract = oBytes > 0 && !(oBytes === 23 && oCode.toLowerCase().startsWith('0xef0100'));
        return {
          address: ownerAddr,
          isContract,
          txCount: oTxCount,
          // Historical field name. Interpret as a nonce/delegation indicator only.
          pubkeyExposed: !isContract && (oTxCount > 0 || oBytes === 23),
        };
      })));
    }

    // An unattached address can have a previous enrollment epoch.
    const cfgRaw = await safeEthCall(rpcUrl, ZK_ACE_V2.safeGuard, SELECTORS.guardConfigs + padAddress32(target));
    const zkAceGuardConfig = decodeSafeGuardConfig(cfgRaw);

    // Cryptographically verify ZkAceSafeGuard & active validator runtime bytecode hashes via pure-JS Keccak-256.
    let guardCodeVerified = null;
    let validatorCodeVerified = null;
    let baseValidatorCodeVerified = null;
    if (guard === ZK_ACE_V2.safeGuard.toLowerCase() || (guard === ZERO_ADDRESS && zkAceGuardConfig)) {
      try {
        const gCode = await rpcCall(rpcUrl, 'eth_getCode', [ZK_ACE_V2.safeGuard, 'latest']);
        guardCodeVerified = Boolean(gCode && gCode !== '0x') &&
          keccak256Hex(gCode).toLowerCase() === EXPECTED_CODE_HASHES.safeGuard.toLowerCase();
      } catch {
        guardCodeVerified = null;
      }
      if (zkAceGuardConfig?.active && zkAceGuardConfig.validator) {
        const expectedValHash =
          zkAceGuardConfig.validator.toLowerCase() === ZK_ACE_V2.sphincsC7Validator.toLowerCase()
            ? EXPECTED_CODE_HASHES.sphincsC7Validator
            : zkAceGuardConfig.validator.toLowerCase() === ZK_ACE_V2.pqMultisigValidator.toLowerCase()
              ? EXPECTED_CODE_HASHES.pqMultisigValidator
              : null;
        if (expectedValHash) {
          try {
            const vCode = await rpcCall(rpcUrl, 'eth_getCode', [zkAceGuardConfig.validator, 'latest']);
            validatorCodeVerified = Boolean(vCode && vCode !== '0x') &&
              keccak256Hex(vCode).toLowerCase() === expectedValHash.toLowerCase();
          } catch {
            validatorCodeVerified = null;
          }
          if (expectedValHash === EXPECTED_CODE_HASHES.pqMultisigValidator) {
            try {
              const baseCode = await rpcCall(rpcUrl, 'eth_getCode', [ZK_ACE_V2.sphincsC7Validator, 'latest']);
              baseValidatorCodeVerified = keccak256Hex(baseCode) === EXPECTED_CODE_HASHES.sphincsC7Validator;
            } catch {
              baseValidatorCodeVerified = null;
            }
          }
        }
      }
    }

    const report = {
      schema: 'zkace-quantum-xray/1',
      scannedAt: new Date().toISOString(),
      blockNumber: BigInt(rpcUrl.block).toString(),
      chain: { key: chainKey, name: chain.name, chainId: observedChainId },
      address: target,
      kind: 'safe',
      balanceEth: formatEthWei(balanceWei),
      codeBytes,
      safe: {
        version,
        singleton,
        threshold: Number(threshold),
        nonce: safeNonce !== null ? safeNonce.toString() : 'unknown',
        guard,
        fallbackHandler,
        modules,
        modulesComplete,
        owners,
        zkAceGuardConfig,
        guardCodeVerified,
        validatorCodeVerified,
        baseValidatorCodeVerified,
      },
    };
    report.assessment = assessQuantumReadiness(report);
    report.migrationPlanPreview = migrationReview(report);
    return report;
  }

  // Probe ERC-1967 Proxy slots
  const [implSlot, adminSlot] = await Promise.all([
    rpcCall(rpcUrl, 'eth_getStorageAt', [target, SLOTS.ERC1967_IMPL, 'latest']),
    rpcCall(rpcUrl, 'eth_getStorageAt', [target, SLOTS.ERC1967_ADMIN, 'latest']),
  ]);
  const implementation = extractAddressFromSlot(implSlot);
  const admin = extractAddressFromSlot(adminSlot);

  if (implementation !== ZERO_ADDRESS) {
    let adminReport = null;
    if (admin !== ZERO_ADDRESS && depth < 1) {
      try {
        adminReport = await scanTarget({ chainKey, address: admin, customRpc, depth: depth + 1, snapshot: rpcUrl });
      } catch {
        adminReport = null;
      }
    }
    const report = {
      schema: 'zkace-quantum-xray/1',
      scannedAt: new Date().toISOString(),
      blockNumber: BigInt(rpcUrl.block).toString(),
      chain: { key: chainKey, name: chain.name, chainId: observedChainId },
      address: target,
      kind: 'erc1967-proxy',
      balanceEth: formatEthWei(balanceWei),
      codeBytes,
      proxy: { implementation, admin, adminReport },
    };
    report.assessment = assessQuantumReadiness(report);
    return report;
  }

  // Generic smart contract — check Ownable owner()
  const ownerRaw = await safeEthCall(rpcUrl, target, SELECTORS.owner);
  const contractOwner = ownerRaw && ownerRaw.length >= 66 ? extractAddressFromSlot(ownerRaw.slice(0, 66)) : null;
  const report = {
    schema: 'zkace-quantum-xray/1',
    scannedAt: new Date().toISOString(),
    blockNumber: BigInt(rpcUrl.block).toString(),
    chain: { key: chainKey, name: chain.name, chainId: observedChainId },
    address: target,
    kind: 'contract',
    balanceEth: formatEthWei(balanceWei),
    codeBytes,
    contractOwner,
  };
  report.assessment = assessQuantumReadiness(report);
  return report;
}

// ============================================================
// DOM rendering
// ============================================================

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'className') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
    else node.setAttribute(k, v);
  }
  for (const child of children) {
    if (typeof child === 'string') node.appendChild(document.createTextNode(child));
    else if (child) node.appendChild(child);
  }
  return node;
}

function gradeClass(grade) {
  if (grade === 'Incomplete') return 'grade-D';
  if (grade.startsWith('A')) return 'grade-A';
  if (grade.startsWith('B')) return 'grade-B';
  if (grade.startsWith('C')) return 'grade-C';
  if (grade.startsWith('D')) return 'grade-D';
  return 'grade-F';
}

function renderReport(root, report) {
  const { assessment } = report;
  const frag = document.createDocumentFragment();

  frag.appendChild(el('h2', { text: report.example
    ? 'Synthetic example · ' + report.example + ' · No RPC used'
    : 'Read-only snapshot · Block ' + report.blockNumber }));
  // Summary Card
  const summaryCard = el('div', { className: 'card' }, [
    el('div', { className: 'grade-row' }, [
      el('div', { className: `grade-box ${gradeClass(assessment.grade)}` }, [
        el('div', { className: 'grade-letter', text: assessment.grade === 'Incomplete' ? '?' : assessment.grade }),
        el('div', { className: 'grade-sub', text: 'Indicator' }),
      ]),
      el('div', {}, [
        el('h2', { style: 'margin:0 0 6px;border:none;padding:0', text: assessment.headline }),
        el('p', { style: 'margin:0;font-size:0.86rem' }, [
          el('code', { text: report.address }),
          `  ·  ${report.chain.name} (chainId ${report.chain.chainId})  ·  Type: ${report.kind.toUpperCase()}`,
        ]),
      ]),
    ]),
  ]);

  summaryCard.appendChild(el('p', { text: 'Indicative only. Nonces cannot establish whether keys are hidden. For recognized Guard configurations, see the runtime check results below. Safe singleton code, modules, off-chain signatures and other chains require separate review.' }));
  // KPIs
  const kpis = [];
  kpis.push({ lbl: 'Balance', val: report.balanceEth });
  if (report.kind === 'safe') {
    const exposed = report.safe.owners.filter((o) => o.pubkeyExposed).length;
    kpis.push({ lbl: 'Safe Version', val: `v${report.safe.version}` });
    kpis.push({ lbl: 'Activity / Threshold', val: `${exposed} / ${report.safe.threshold} (of ${report.safe.owners.length})` });
    kpis.push({ lbl: 'Enabled Modules', val: String(report.safe.modules.length) + (report.safe.modulesComplete ? '' : '+ (incomplete)') });
  } else if (report.kind === 'eoa' || report.kind === 'eip7702-eoa') {
    kpis.push({ lbl: 'Account nonce', val: String(report.txCount) });
    kpis.push({ lbl: 'Activity indicator', val: report.txCount > 0 || report.kind === 'eip7702-eoa' ? 'YES' : 'UNKNOWN' });
    kpis.push({ lbl: 'Account Type', val: report.kind === 'eip7702-eoa' ? 'EIP-7702' : 'EOA' });
  } else if (report.kind === 'erc1967-proxy') {
    kpis.push({ lbl: 'Bytecode Size', val: `${report.codeBytes} B` });
    kpis.push({ lbl: 'Admin Type', val: report.proxy.adminReport ? report.proxy.adminReport.kind.toUpperCase() : report.proxy.admin === ZERO_ADDRESS ? 'NONE/CUSTOM' : 'UNKNOWN' });
    kpis.push({ lbl: 'Admin Grade', val: report.proxy.adminReport ? report.proxy.adminReport.assessment.grade : 'N/A' });
  } else {
    kpis.push({ lbl: 'Bytecode Size', val: `${report.codeBytes} B` });
    kpis.push({ lbl: 'Kind', val: 'CONTRACT' });
    kpis.push({ lbl: 'Ownable Owner', val: report.contractOwner ? `${report.contractOwner.slice(0, 10)}...` : 'N/A' });
  }
  summaryCard.appendChild(
    el(
      'div',
      { className: 'kpi-grid' },
      kpis.map((k) =>
        el('div', { className: 'kpi' }, [
          el('div', { className: 'kpi-val', text: k.val }),
          el('div', { className: 'kpi-lbl', text: k.lbl }),
        ]),
      ),
    ),
  );

  if (report.kind === 'safe' && report.safe.guard === ZK_ACE_V2.safeGuard.toLowerCase()) {
    const label = value => value === true ? 'matched' : value === false ? 'mismatch' : 'unverified';
    const parts = ['Guard ' + label(report.safe.guardCodeVerified), 'validator ' + label(report.safe.validatorCodeVerified)];
    if (report.safe.zkAceGuardConfig?.validator === ZK_ACE_V2.pqMultisigValidator.toLowerCase()) {
      parts.push('underlying C7 ' + label(report.safe.baseValidatorCodeVerified));
    }
    summaryCard.appendChild(el('p', { text: 'Runtime checks · ' + parts.join(' · ') }));
  }

  // Findings
  summaryCard.appendChild(el('h3', { text: 'Security & Quantum Readiness Findings' }));
  for (const f of assessment.findings) {
    summaryCard.appendChild(
      el('div', { className: `finding ${f.severity}` }, [
        el('div', { className: 'finding-head' }, [
          el('span', { className: `sev sev-${f.severity}`, text: f.severity }),
          el('span', { text: f.title }),
        ]),
        el('p', { style: 'margin:0;font-size:0.86rem', text: f.detail }),
      ]),
    );
  }

  summaryCard.appendChild(el('p', { text: 'The team summary shares aggregate counts and grade. Full JSON includes addresses, balances and configuration. Review files before sharing.' }));
  const actions = el('div', { className: 'actions' }, [
    el('button', { type: 'button', className: 'btn', text: 'Download team summary',
      onClick: () => downloadJson(teamSummary(report), 'zkace-team-summary.json') }),
    el('button', { type: 'button', className: 'btn btn-sec', text: 'Download full JSON',
      onClick: () => downloadJson(report, 'zkace-full-' + report.chain.key + '.json') }),
    el('button', {
      type: 'button',
      className: 'btn btn-sec',
      text: 'Copy full JSON',
      'aria-live': 'polite',
      onClick: async (ev) => {
        const button = ev.currentTarget;
        try {
          await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
          button.textContent = 'Copied!';
        } catch {
          button.textContent = 'Copy failed. Download JSON instead.';
        }
        setTimeout(() => { button.textContent = 'Copy full JSON'; }, 2500);
      },
    }),
  ]);
  summaryCard.appendChild(actions);
  frag.appendChild(summaryCard);

  // Safe Owners & Guard Details Card
  if (report.kind === 'safe') {
    const safeCard = el('div', { className: 'card' }, [
      el('h2', { style: 'margin-top:0', text: `Safe v${report.safe.version} Owner & Guard Breakdown` }),
      el('p', {}, [
        'Guard Slot (',
        el('code', { text: SLOTS.SAFE_GUARD.slice(0, 14) + '...' }),
        '): ',
        el('code', { text: report.safe.guard }),
        '  |  Nonce: ',
        el('code', { text: report.safe.nonce }),
      ]),
    ]);

    const tbody = el('tbody');
    report.safe.owners.forEach((o, i) => {
      const statusCell = o.isContract
        ? el('td', { className: 'tag-warn', text: 'SMART CONTRACT (INSPECT)' })
        : o.pubkeyExposed
          ? el('td', { className: 'tag-bad', text: `ACTIVITY (nonce ${o.txCount})` })
          : el('td', { className: 'tag-warn', text: 'UNKNOWN (nonce 0)' });
      tbody.appendChild(
        el('tr', {}, [
          el('td', { text: String(i + 1) }),
          el('td', { text: o.address }),
          el('td', { text: o.isContract ? 'Contract' : 'EOA' }),
          statusCell,
        ]),
      );
    });
    safeCard.appendChild(
      el('div', { style: 'overflow-x:auto', role: 'region', tabindex: '0', 'aria-label': 'Safe owners' }, [
        el('table', {}, [
          el('thead', {}, [
            el('tr', {}, [
              el('th', { text: '#' }),
              el('th', { text: 'Owner Address' }),
              el('th', { text: 'Type' }),
              el('th', { text: 'Activity indicator' }),
            ]),
          ]),
          tbody,
        ]),
      ]),
    );

    safeCard.appendChild(el('h3', { text: 'Review a Safe Transaction Builder preview' }));
    const plan = report.migrationPlanPreview;
    if (plan.reasons) {
      safeCard.appendChild(el('p', { text: 'Attachment preview withheld. ' + plan.reasons.join(' ') }));
    } else {
      const preview = builderForReport(report);
      const input = el('textarea', { id: 'compare-builder', rows: '5', spellcheck: 'false', autocomplete: 'off' });
      const result = el('p', { role: 'status' });
      const compare = () => {
        try {
          if (!input.value.trim()) throw new Error('Paste the exported JSON first.');
          result.textContent = compareBuilder(report, JSON.parse(input.value));
        } catch (error) {
          result.textContent = error instanceof SyntaxError ? 'Invalid JSON. Paste the entire file.' : error.message;
        }
      };
      input.addEventListener('input', () => { result.textContent = ''; });
      safeCard.appendChild(el('div', {}, [
        el('p', { text: 'Step 1 · Review one setGuard call for Safe nonce ' + report.safe.nonce + ' on chain ' + report.chain.chainId +
          '. Value 0 wei. This file is executable calldata for review only. Never submit it. It omits enrollment and cannot by itself enable PQ checks.' }),
        el('p', { text: 'Target ' + report.address + ' · Predicted Guard ' + ZK_ACE_V2.safeGuard }),
        el('div', { className: 'actions' }, [
          el('button', { type: 'button', className: 'btn btn-sec', text: 'Download preview JSON',
            onClick: () => downloadJson(preview, 'zkace-preview-' + report.chain.key + '-' + report.address.slice(0, 10) + '.json') }),
          el('button', { type: 'button', className: 'btn btn-sec', text: 'Load this example for comparison',
            onClick: () => { input.value = JSON.stringify(preview, null, 2); input.focus(); compare(); } }),
        ]),
        el('label', { for: 'compare-builder', text: 'Step 2 · Paste a teammate’s ZK-ACE preview JSON' }),
        input,
        el('button', { type: 'button', className: 'btn', text: 'Compare with this snapshot', onClick: compare }),
        result,
        el('p', { text: 'Only this ZK-ACE export format is compared. A match checks the call and configuration locally. It cannot authenticate the file or prove compatibility. Repeat the review after any change.' }),
        el('details', {}, [el('summary', { text: 'Separate enrollment requirements' }),
          el('pre', { text: JSON.stringify(plan, null, 2), tabindex: '0' })]),
      ]));
    }
    frag.appendChild(safeCard);
  }

  root.replaceChildren(frag);
  root.classList.remove('hidden');
}

// Browser bootstrap (skipped cleanly when imported in Node/Vitest!)
if (typeof document !== 'undefined') {
  const form = document.getElementById('scan-form');
  const chainEl = document.getElementById('chain-select');
  const addrEl = document.getElementById('address-input');
  const rpcEl = document.getElementById('rpc-input');
  const btnEl = document.getElementById('scan-btn');
  const statusEl = document.getElementById('status-bar');
  const resultsRoot = document.getElementById('results-root');

  const cancel = document.getElementById('cancel-scan');
  const trial = document.getElementById('trial-scenario');
  function showTrial(focus) {
    invalidate();
    addrEl.value = '';
    renderReport(resultsRoot, exampleSafe(trial.value));
    statusEl.className = 'status-bar';
    statusEl.textContent = 'Showing synthetic data. Start a separate scan to query a network.';
    if (focus) resultsRoot.focus();
  }
  document.getElementById('try-sample').addEventListener('click', () => showTrial(true));
  trial.addEventListener('change', invalidate);
  cancel.addEventListener('click', () => {
    invalidate();
    statusEl.textContent = 'Scan cancelled. You can retry.';
    btnEl.focus();
  });
  let revision = 0;
  let activeScan;
  function invalidate() {
    activeScan?.abort();
    cancel.hidden = true;
    revision++;
    resultsRoot.setAttribute('aria-busy', 'false');
    resultsRoot.replaceChildren();
    resultsRoot.classList.add('hidden');
    btnEl.disabled = false;
    statusEl.textContent = '';
  }
  form?.addEventListener('input', invalidate);
  async function runScan() {
    invalidate();
    const scan = revision;
    activeScan = new AbortController();
    statusEl.className = 'status-bar';
    statusEl.textContent = 'Reading the selected RPC. No wallet connection needed…';
    btnEl.disabled = true;
    cancel.hidden = false;
    resultsRoot.setAttribute('aria-busy', 'true');
    try {
      const report = await scanTarget({
        chainKey: chainEl.value,
        address: addrEl.value,
        customRpc: rpcEl.value,
        signal: activeScan.signal,
      });
      if (scan !== revision) return;
      renderReport(resultsRoot, report);
      statusEl.textContent = `Scan complete at ${report.scannedAt} · Grade ${report.assessment.grade}`;
    } catch (err) {
      if (scan !== revision) return;
      statusEl.className = 'status-bar error';
      statusEl.textContent = `Scan failed: ${err instanceof Error ? err.message : String(err)}`;
    } finally {
      if (scan === revision) {
        btnEl.disabled = false;
        cancel.hidden = true;
        resultsRoot.setAttribute('aria-busy', 'false');
      }
    }
  }

  form?.addEventListener('submit', (e) => {
    e.preventDefault();
    return runScan();
  });

  document.querySelectorAll('.chip[data-addr]').forEach((chip) => {
    chip.addEventListener('click', () => {
      chainEl.value = chip.getAttribute('data-chain') || 'ethereum';
      addrEl.value = chip.getAttribute('data-addr') || '';
      invalidate();
      statusEl.textContent = 'Confirm the network and RPC before starting the read.';
    });
  });

  // Support deep links like /scanner.html?chain=arbitrum&address=0x...
  const params = new URLSearchParams(window.location.search);
  const qChain = params.get('chain');
  const qAddr = params.get('address');
  if (qChain && Object.hasOwn(CHAINS, qChain)) chainEl.value = qChain;
  if (qAddr && isValidAddress(qAddr)) {
    addrEl.value = qAddr;
    statusEl.textContent = 'Address filled from link. Confirm the network and RPC before starting the read.';
  } else if (window.location.hash === '#trial') showTrial(false);
}
