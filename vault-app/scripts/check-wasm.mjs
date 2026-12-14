import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

// Exercise the actual glue/wasm pair without deriving credentials or signing.
const root = process.argv[2] ? pathToFileURL(resolve(process.argv[2]) + '/') : new URL('../public/', import.meta.url);
for (const scheme of ['sphincs', 'stark']) {
  const base = 'wasm/' + scheme + '/zk_ace_' + scheme + '_wasm';
  const data = await readFile(new URL(base + '_bg.wasm', root));
  const glue = await import(new URL(base + '.js', root));
  const wasm = await glue.default({ module_or_path: data });
  const api = scheme === 'sphincs'
    ? ['verify_sphincs_user_op', 'compute_sphincs_commitment']
    : ['generate_stark_v2_eip1271_proof', 'generate_stark_v2_proof', 'compute_stark_v2_commitment'];
  for (const name of api) {
    if (typeof glue[name] !== 'function' || typeof wasm[name] !== 'function') {
      throw new Error('Missing WASM export ' + name);
    }
  }
  if (scheme === 'sphincs') {
    const fixture = async name => (await readFile(new URL('../../contracts/test/fixtures/sphincs/' + name +
      '.hex', import.meta.url), 'utf8')).trim();
    const com = await fixture('commitment');
    const sig = await fixture('sig_nonce0');
    const hash = '0x' + 'aa'.repeat(32);
    if (!glue.verify_sphincs_user_op(com, 42161n, 0n, hash, sig) ||
        glue.verify_sphincs_user_op(com, 42161n, 1n, hash, sig)) {
      throw new Error('C7 verifier does not match public contract fixtures');
    }
    for (const name of ['sign_user_op', 'sign_eip1271', 'commitment', 'destroy']) {
      if (typeof glue.SphincsSession?.prototype[name] !== 'function') throw new Error('Missing signer method ' + name);
    }
  }
  console.log(scheme, data.length, 'bytes loaded');
}
