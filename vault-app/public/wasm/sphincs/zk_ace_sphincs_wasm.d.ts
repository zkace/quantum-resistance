/* tslint:disable */
/* eslint-disable */

/**
 * Session-scoped SPHINCS- C7 signer with cached top Merkle subtree.
 * Secret seed is zeroized on drop / `destroy()`.
 */
export class SphincsSession {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Canonical 32-byte identity commitment (pkSeed16 || pkRoot16) as 0x-prefixed hex.
     */
    commitment(): string;
    /**
     * Immediately zeroize and release secret key material.
     */
    destroy(): void;
    /**
     * Derive directly from a normalized BIP-39 mnemonic inside WASM.
     */
    static from_mnemonic(mnemonic: string): SphincsSession;
    /**
     * Construct a session from a 64-byte master seed (derived in JS via PBKDF2-SHA512).
     */
    constructor(master_seed: Uint8Array);
    /**
     * Sign an EIP-1271 digest bound to (chain_id, account_address).
     */
    sign_eip1271(chain_id: bigint, account_hex: string, digest_hex: string): string;
    /**
     * Sign an ERC-4337 UserOperation hash bound to (chain_id, zk_nonce).
     * Returns 0x-prefixed 3,704-byte SPHINCS- C7 signature hex.
     */
    sign_user_op(chain_id: bigint, zk_nonce: bigint, user_op_hash_hex: string): string;
}

/**
 * Stateless helper: compute the 32-byte SPHINCS- C7 commitment from a 64-byte master seed.
 */
export function compute_sphincs_commitment(master_seed: Uint8Array): string;

/**
 * Stateless verifier helper (browser-side sanity check before submitting to bundler).
 */
export function verify_sphincs_user_op(commitment_hex: string, chain_id: bigint, zk_nonce: bigint, user_op_hash_hex: string, sig_hex: string): boolean;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_sphincssession_free: (a: number, b: number) => void;
    readonly compute_sphincs_commitment: (a: number, b: number) => [number, number, number, number];
    readonly sphincssession_commitment: (a: number) => [number, number, number, number];
    readonly sphincssession_destroy: (a: number) => void;
    readonly sphincssession_from_mnemonic: (a: number, b: number) => [number, number, number];
    readonly sphincssession_from_seed: (a: number, b: number) => [number, number, number];
    readonly sphincssession_sign_eip1271: (a: number, b: bigint, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly sphincssession_sign_user_op: (a: number, b: bigint, c: bigint, d: number, e: number) => [number, number, number, number];
    readonly verify_sphincs_user_op: (a: number, b: number, c: bigint, d: bigint, e: number, f: number, g: number, h: number) => [number, number, number];
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
