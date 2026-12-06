/// <reference lib="webworker" />
// ============================================================
// ZK-ACE v2 Web Worker — Off-Main-Thread Post-Quantum Crypto
// ============================================================
// Keeps ALL secret material (PBKDF2 derived seeds, SPHINCS- C7
// sk_seed, STARK v2 256-bit secret) isolated off the UI thread.
// Zeroizes all secrets immediately on logout/destroy.

import { pbkdf2Async } from '@noble/hashes/pbkdf2';
import { sha512 } from '@noble/hashes/sha512';

type Scheme = 'sphincs-c7' | 'stark-v2';

const KDF_ITERATIONS = 600_000;
const SPHINCS_SALT = 'ZK-ACE-SPHINCS-C7-v2';
const STARK_SALT = 'ZK-ACE-STARK-V2-POSEIDON2';

let sphincsMod: any = null;
let starkMod: any = null;

// Active session secrets (isolated inside Worker memory, zeroized on lock)
let activeSphincsSession: any = null;
let activeStarkSecret: Uint8Array | null = null;
let activeSphincsCom: string | null = null;
let activeStarkCom: string | null = null;

async function loadSphincs() {
  if (sphincsMod) return sphincsMod;
  const jsUrl = new URL('/wasm/sphincs/zk_ace_sphincs_wasm.js', self.location.origin).href;
  const wasmUrl = new URL('/wasm/sphincs/zk_ace_sphincs_wasm_bg.wasm', self.location.origin).href;
  const mod = await import(/* @vite-ignore */ jsUrl);
  await mod.default(wasmUrl);
  sphincsMod = mod;
  return mod;
}

async function loadStark() {
  if (starkMod) return starkMod;
  const jsUrl = new URL('/wasm/stark/zk_ace_stark_wasm.js', self.location.origin).href;
  const wasmUrl = new URL('/wasm/stark/zk_ace_stark_wasm_bg.wasm', self.location.origin).href;
  const mod = await import(/* @vite-ignore */ jsUrl);
  await mod.default(wasmUrl);
  starkMod = mod;
  return mod;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '0x';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function destroySession() {
  if (activeSphincsSession) {
    try {
      activeSphincsSession.destroy();
    } catch {
      // ignore
    }
    activeSphincsSession = null;
  }
  if (activeStarkSecret) {
    activeStarkSecret.fill(0);
    activeStarkSecret = null;
  }
  activeSphincsCom = null;
  activeStarkCom = null;
}

async function deriveSeedsFromMnemonic(mnemonic: string) {
  const enc = new TextEncoder();
  const pw = enc.encode(mnemonic.normalize('NFKD'));
  const [sphincsSeed, starkSeed] = await Promise.all([
    pbkdf2Async(sha512, pw, enc.encode(SPHINCS_SALT), { c: KDF_ITERATIONS, dkLen: 64 }),
    pbkdf2Async(sha512, pw, enc.encode(STARK_SALT), { c: KDF_ITERATIONS, dkLen: 32 }),
  ]);
  pw.fill(0);
  return { sphincsSeed, starkSeed };
}

self.onmessage = async (ev: MessageEvent) => {
  const { id, type, payload } = ev.data as { id: number; type: string; payload?: any };

  try {
    if (type === 'warmup') {
      await loadSphincs();
      self.postMessage({ id, ok: true, result: { ready: true } });
      return;
    }

    if (type === 'unlock') {
      destroySession();
      const { mnemonic, scheme } = payload as { mnemonic: string; scheme: Scheme };
      const { sphincsSeed, starkSeed } = await deriveSeedsFromMnemonic(mnemonic);

      const sMod = await loadSphincs();
      activeSphincsSession = new sMod.SphincsSession(sphincsSeed);
      sphincsSeed.fill(0);
      activeSphincsCom = activeSphincsSession.commitment() as string;

      activeStarkSecret = starkSeed;
      if (scheme === 'stark-v2') {
        const zMod = await loadStark();
        activeStarkCom = zMod.compute_stark_v2_commitment(bytesToHex(activeStarkSecret)) as string;
      } else {
        activeStarkCom = null;
      }

      self.postMessage({
        id,
        ok: true,
        result: {
          sphincsCom: activeSphincsCom,
          starkCom: activeStarkCom,
        },
      });
      return;
    }

    if (type === 'computeStarkCommitment') {
      if (!activeStarkSecret) throw new Error('Vault is locked');
      if (!activeStarkCom) {
        const zMod = await loadStark();
        activeStarkCom = zMod.compute_stark_v2_commitment(bytesToHex(activeStarkSecret)) as string;
      }
      self.postMessage({ id, ok: true, result: { starkCom: activeStarkCom } });
      return;
    }

    if (type === 'deriveNewCommitment') {
      const { mnemonic, scheme } = payload as { mnemonic: string; scheme: Scheme };
      const { sphincsSeed, starkSeed } = await deriveSeedsFromMnemonic(mnemonic);
      try {
        let commitment: string;
        if (scheme === 'sphincs-c7') {
          const sMod = await loadSphincs();
          commitment = sMod.compute_sphincs_commitment(sphincsSeed) as string;
        } else {
          const zMod = await loadStark();
          commitment = zMod.compute_stark_v2_commitment(bytesToHex(starkSeed)) as string;
        }
        self.postMessage({ id, ok: true, result: { commitment } });
      } finally {
        sphincsSeed.fill(0);
        starkSeed.fill(0);
      }
      return;
    }

    if (type === 'authorize') {
      const { scheme, chainId, zkNonce, userOpHash } = payload as {
        scheme: Scheme;
        chainId: string;
        zkNonce: string;
        userOpHash: string;
      };
      const t0 = performance.now();

      if (scheme === 'sphincs-c7') {
        if (!activeSphincsSession) throw new Error('Vault session is locked');
        const sig = activeSphincsSession.sign_user_op(
          BigInt(chainId),
          BigInt(zkNonce),
          userOpHash,
        ) as string;
        const ms = Math.round(performance.now() - t0);
        self.postMessage({
          id,
          ok: true,
          result: {
            signature: sig,
            byteLength: (sig.length - 2) / 2,
            elapsedMs: ms,
          },
        });
        return;
      }

      if (!activeStarkSecret) throw new Error('Vault session is locked');
      const zMod = await loadStark();
      // Pass u64 chain_id/nonce as exact decimal strings (avoid JS 53-bit Number precision loss)
      const witnessJson = JSON.stringify({
        secret: bytesToHex(activeStarkSecret),
        chain_id: chainId,
        nonce: zkNonce,
        user_op_hash: userOpHash,
      });
      const parsed = JSON.parse(zMod.generate_stark_v2_proof(witnessJson)) as {
        proof: string;
        id_com: string;
        proof_bytes: number;
      };
      const ms = Math.round(performance.now() - t0);
      self.postMessage({
        id,
        ok: true,
        result: {
          signature: parsed.proof,
          byteLength: parsed.proof_bytes,
          elapsedMs: ms,
        },
      });
      return;
    }

    if (type === 'signEip1271') {
      const { scheme, chainId, account, scopedDigest } = payload as {
        scheme: Scheme;
        chainId: string;
        account: string;
        scopedDigest: string;
      };
      const t0 = performance.now();

      if (scheme === 'sphincs-c7') {
        if (!activeSphincsSession) throw new Error('Vault session is locked');
        const sig = activeSphincsSession.sign_eip1271(
          BigInt(chainId),
          account,
          scopedDigest,
        ) as string;
        const ms = Math.round(performance.now() - t0);
        self.postMessage({
          id,
          ok: true,
          result: {
            signature: sig,
            byteLength: (sig.length - 2) / 2,
            elapsedMs: ms,
          },
        });
        return;
      }

      if (!activeStarkSecret) throw new Error('Vault session is locked');
      const zMod = await loadStark();
      const sig = zMod.generate_stark_v2_eip1271_proof(
        bytesToHex(activeStarkSecret),
        BigInt(chainId),
        account,
        scopedDigest,
      ) as string;
      const ms = Math.round(performance.now() - t0);
      self.postMessage({
        id,
        ok: true,
        result: {
          signature: sig,
          byteLength: (sig.length - 2) / 2,
          elapsedMs: ms,
        },
      });
      return;
    }

    if (type === 'verifySphincsUserOp') {
      const { commitment, chainId, zkNonce, userOpHash, signature } = payload as {
        commitment: string;
        chainId: string;
        zkNonce: string;
        userOpHash: string;
        signature: string;
      };
      const sMod = await loadSphincs();
      const valid = Boolean(
        sMod.verify_sphincs_user_op(commitment, BigInt(chainId), BigInt(zkNonce), userOpHash, signature),
      );
      self.postMessage({ id, ok: true, result: { valid } });
      return;
    }

    if (type === 'lock') {
      destroySession();
      self.postMessage({ id, ok: true, result: { locked: true } });
      return;
    }

    throw new Error(`Unknown worker message: ${type}`);
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
};
