// Offline consumer smoke test. Pass a static vault root and the public C7 fixture directory.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { ZkAceProver } from '@zkace/sdk';

const [root, vectors] = process.argv.slice(2);
if (!root || !vectors) throw new Error('Usage: node verify.mjs VAULT_STATIC_ROOT PUBLIC_C7_FIXTURES');
const prover = new ZkAceProver();
for (const scheme of ['sphincs', 'stark']) {
  const base = resolve(root, 'wasm', scheme, 'zk_ace_' + scheme + '_wasm');
  const glue = await import(pathToFileURL(base + '.js'));
  await glue.default({ module_or_path: await readFile(base + '_bg.wasm') });
  await prover.init(glue);
}
assert.ok(prover.isReady('stark-v2') && prover.isReady('sphincs-c7'));
// isReady checks the JS interface. Check actual C7 results independently of that flag.
const c7 = await import(pathToFileURL(resolve(root, 'wasm/sphincs/zk_ace_sphincs_wasm.js')));
const fixture = async name => (await readFile(resolve(vectors, name + '.hex'), 'utf8')).trim();
const commitment = await fixture('commitment');
const signature = await fixture('sig_nonce0');
for (const nonce of [0n, 1n]) {
  assert.equal(c7.verify_sphincs_user_op(commitment, 42161n, nonce, '0x' + 'aa'.repeat(32), signature), nonce === 0n);
}
console.log('Both prover interfaces registered. Public C7 vector passed at nonce 0 and failed at nonce 1.');
