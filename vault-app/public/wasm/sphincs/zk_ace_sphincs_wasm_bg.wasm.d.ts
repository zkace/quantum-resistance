/* tslint:disable */
/* eslint-disable */
export const memory: WebAssembly.Memory;
export const __wbg_sphincssession_free: (a: number, b: number) => void;
export const compute_sphincs_commitment: (a: number, b: number) => [number, number, number, number];
export const sphincssession_commitment: (a: number) => [number, number, number, number];
export const sphincssession_destroy: (a: number) => void;
export const sphincssession_from_mnemonic: (a: number, b: number) => [number, number, number];
export const sphincssession_from_seed: (a: number, b: number) => [number, number, number];
export const sphincssession_sign_eip1271: (a: number, b: bigint, c: number, d: number, e: number, f: number) => [number, number, number, number];
export const sphincssession_sign_user_op: (a: number, b: bigint, c: bigint, d: number, e: number) => [number, number, number, number];
export const verify_sphincs_user_op: (a: number, b: number, c: bigint, d: bigint, e: number, f: number, g: number, h: number) => [number, number, number];
export const __wbindgen_externrefs: WebAssembly.Table;
export const __wbindgen_malloc: (a: number, b: number) => number;
export const __externref_table_dealloc: (a: number) => void;
export const __wbindgen_free: (a: number, b: number, c: number) => void;
export const __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
export const __wbindgen_start: () => void;
