#!/usr/bin/env node
// Node 24. Offline smoke tests of the actual build with minimal browser adapters.
// No private inputs, credential derivation, signing, devices or network access.
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { runInNewContext } from 'node:vm';

const root = fileURLToPath(new URL('../', import.meta.url));
const site = resolve(root, process.env.WEBSITE_DIST || 'website/dist');
const vault = resolve(root, process.env.VAULT_DIST || 'vault-app/dist');
const assets = resolve(vault, 'assets');
const workers = (await readdir(assets)).filter(f => /^crypto-worker-.*\.js$/.test(f));
assert.equal(workers.length, 1, 'Expected one compiled crypto worker');
const html = await readFile(resolve(vault, 'index.html'), 'utf8');
const entry = html.match(/<script[^>]+src="\/(assets\/index-[^"]+\.js)"/)?.[1];
assert.ok(entry, 'Missing vault entry point');
const app = await readFile(resolve(vault, entry), 'utf8');
assert.ok(app.includes(workers[0]), 'Main bundle does not reference the worker');
const origin = 'https://preview.invalid';
const base = '/wasm/sphincs/zk_ace_sphincs_wasm';
const fixture = async name => (await readFile(resolve(root, 'contracts/test/fixtures/sphincs', name + '.hex'), 'utf8')).trim();

let reply;
globalThis.self = { location: { origin }, postMessage: msg => { reply = msg; } };
const hooks = registerHooks({
  resolve(specifier, context, next) {
    if (specifier === origin + base + '.js') {
      return { url: pathToFileURL(vault + base + '.js').href, shortCircuit: true };
    }
    return next(specifier, context);
  },
});
globalThis.fetch = async url => {
  assert.equal(String(url), origin + base + '_bg.wasm');
  return new Response(await readFile(vault + base + '_bg.wasm'), {
    headers: { 'Content-Type': 'application/wasm' },
  });
};
await import(pathToFileURL(resolve(assets, workers[0])));
let id = 0;
async function dispatch(type, payload) {
  reply = undefined;
  await self.onmessage({ data: { id: ++id, type, payload } });
  assert.equal(reply?.id, id);
  return reply;
}
assert.equal((await dispatch('warmup')).result?.ready, true);
const publicInput = {
  chainId: '42161', zkNonce: '0', userOpHash: '0x' + 'aa'.repeat(32),
  commitment: await fixture('commitment'), signature: await fixture('sig_nonce0'),
};
assert.equal((await dispatch('verifySphincsUserOp', publicInput)).result?.valid, true);
assert.equal((await dispatch('verifySphincsUserOp', { ...publicInput, zkNonce: '1' })).result?.valid, false);
assert.match((await dispatch('verifySphincsUserOp', { ...publicInput, zkNonce: String(1n << 64n) })).error, /uint64/);
assert.equal((await dispatch('lock')).result?.locked, true);
assert.match((await dispatch('computeStarkCommitment')).error, /locked/i);
hooks.deregister();
console.log('Built worker loaded C7 via JS/WASM, checked the public vector, rejected wrong and oversized counters, and locked.');

const homepage = await readFile(resolve(site, 'index.html'), 'utf8');
assert.ok(homepage.includes('<script src="/hero.js" defer></script>'), 'Missing external hero.js script tag on index.html');
const motionScript = await readFile(resolve(site, 'hero.js'), 'utf8');
assert.ok(motionScript.includes('requestAnimationFrame'), 'Missing landing animation in hero.js');
for (const reduced of [true, false]) {
  let frame = 0;
  const nop = () => {};
  const toggle = { hidden: true, addEventListener(name, handler) { this[name] = handler; } };
  const canvas = { offsetWidth: 100, offsetHeight: 100, getContext: () => new Proxy({}, { get: () => nop }) };
  const motion = { matches: reduced, addEventListener(name, handler) { this[name] = handler; } };
  runInNewContext(motionScript, {
    window: { matchMedia: () => motion, addEventListener: nop },
    document: { getElementById: id => id === 'motion' ? toggle : canvas, addEventListener: nop },
    requestAnimationFrame: () => ++frame, cancelAnimationFrame: () => { frame = 0; },
  }, { timeout: 1000 });
  assert.equal(toggle.hidden, false);
  assert.equal(frame, reduced ? 0 : 1);
  toggle.click();
  assert.equal(frame, reduced ? 1 : 0);
  motion.matches = true;
  motion.change();
  assert.equal(frame, 0);
}
console.log('Landing animation respected reduced motion, preference changes and manual toggling in the Node adapter.');

// Exercise actual browser entry points with fixture-only adapters. A request
// beyond the already-loaded same-origin WASM is a test failure.
let calls = 0;
globalThis.fetch = async () => { calls++; throw new Error('Unexpected fetch during the trial'); };
class NodeStub {
  classList = { add() {}, remove() {}, contains: () => false };
  relList = { supports: () => true };
  style = {};
  children = [];
  options = [];
  value = '';
  listeners = {};
  setAttribute(key, value) { this[key] = value; }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  click() { return this.listeners.click({ currentTarget: this }); }
  focus() {}
  select() {}
  append(...nodes) { this.children.push(...nodes); }
  appendChild(node) { this.append(node); }
  replaceChildren(...nodes) { this.children = nodes; }
  get textContent() { return this.children.map(n => typeof n === 'string' ? n : n.textContent).join(' '); }
  set textContent(text) { this.children = [text]; }
  find(predicate) {
    if (predicate(this)) return this;
    for (const child of this.children) {
      const hit = child?.find?.(predicate);
      if (hit) return hit;
    }
  }
}
function mount(source, hash = '') {
  const nodes = new Map([...source.matchAll(/\bid="([^"]+)"/g)].map(([, name]) => [name, new NodeStub()]));
  const el = name => { assert.ok(nodes.has(name), 'Missing #' + name); return nodes.get(name); };
  globalThis.window = { location: { search: '', hash }, setTimeout, clearTimeout, addEventListener() {} };
  globalThis.document = {
    getElementById: el, createElement: () => new NodeStub(), createDocumentFragment: () => new NodeStub(),
    createTextNode: msg => msg, querySelector: () => null, querySelectorAll: () => [],
  };
  return el;
}
const scan = mount(await readFile(resolve(site, 'scanner.html'), 'utf8'), '#trial');
scan('trial-scenario').value = 'review';
await import(pathToFileURL(resolve(site, 'scanner.js')));
const results = scan('results-root');
const button = label => results.find(n => n.children[0] === label);
assert.match(results.textContent, /Synthetic example/);
await button('Load this example for comparison').click();
const exported = results.find(n => n.id === 'compare-builder').value;
assert.equal(JSON.parse(exported).chainId, '42161');
assert.match(results.textContent, /Matches this snapshot/);
scan('trial-scenario').value = 'changed';
await scan('try-sample').click();
results.find(n => n.id === 'compare-builder').value = exported;
await button('Compare with this snapshot').click();
assert.match(results.textContent, /Different snapshot/);
scan('trial-scenario').value = 'incomplete';
await scan('try-sample').click();
assert.match(results.textContent, /withheld/);
assert.equal(button('Download preview JSON'), undefined);

// A cancelled request can still resolve after a retry. It cannot replace the new result.
assert.equal(calls, 0);
const forbidNetwork = globalThis.fetch;
let complete;
let requestSignal;
globalThis.fetch = (_, options) => {
  assert.equal(JSON.parse(options.body).method, 'eth_chainId');
  requestSignal = options.signal;
  return new Promise(resolve => { complete = resolve; });
};
scan('chain-select').value = 'ethereum';
scan('address-input').value = '0x' + '44'.repeat(20);
const submit = () => scan('scan-form').listeners.submit({ preventDefault() {} });
const stale = submit();
assert.equal(scan('scan-btn').disabled, true);
await scan('cancel-scan').click();
assert.ok(requestSignal.aborted);
assert.match(scan('status-bar').textContent, /cancelled/);
globalThis.fetch = async () => Response.json({ result: '0x2' });
await submit();
assert.match(scan('status-bar').textContent, /chain ID mismatch/);
scan('trial-scenario').value = 'review';
await scan('try-sample').click();
complete(Response.json({ result: '0x2' }));
await stale;
assert.match(results.textContent, /Synthetic example/);
assert.equal(scan('scan-btn').disabled, false);
globalThis.fetch = forbidNetwork;

let lastWorker = Promise.resolve();
globalThis.Worker = class {
  postMessage(data) {
    lastWorker = lastWorker.then(async () => {
      await self.onmessage({ data });
      this.onmessage({ data: reply });
    });
  }
};
// A clean browser has accessible, empty storage. Denial is a separate journey.
Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: { getItem: () => null } });
const ui = mount(html);
await import(pathToFileURL(resolve(vault, entry)));
await lastWorker;
await ui('trial-verify').click();
assert.match(ui('trial-result').textContent, /counter 1 as expected/);
ui('trial-scenario').value = 'revert';
await ui('trial-check').click();
assert.match(ui('trial-receipt').textContent, /operation reverted/);
await ui('support-summary').click();
const summary = JSON.parse(ui('support-json').value);
assert.equal(summary.policy, 'preview', 'Release-enabled JavaScript cannot pass preview checks');
assert.equal(summary.state, 'unchecked');
assert.equal(calls, 0);
console.log('Built scanner handoff, stale/withheld cases and vault C7, receipt and support trials passed without provider access.');
