#!/usr/bin/env node
// Read-only SHA-256 release manifest generator for ZK-ACE v2 static builds
// (`website/dist` and `vault-app/dist`). Helps operators verify exact bytes
// synced into Caddy's static staging roots without modifying hosting config.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

function walkSorted(dir, baseDir = dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkSorted(full, baseDir));
    } else if (entry.isFile()) {
      const rel = path.relative(baseDir, full).split(path.sep).join('/');
      const buf = fs.readFileSync(full);
      const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
      out.push({ path: rel, bytes: buf.length, sha256 });
    } else {
      throw new Error('Unsupported build entry ' + full);
    }
  }
  return out.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
}

function summarizeDist(label, dir) {
  const files = walkSorted(dir);
  const rootHash = crypto
    .createHash('sha256')
    .update(files.map((f) => `${f.sha256}  ${f.path}\n`).join(''))
    .digest('hex');
  return {
    label: label + ' (' + path.relative(repoRoot, dir) + ')',
    dir: path.relative(repoRoot, dir),
    fileCount: files.length,
    totalBytes: files.reduce((acc, f) => acc + f.bytes, 0),
    manifestSha256: rootHash,
    files,
  };
}

const website = summarizeDist('zkace.io', path.resolve(repoRoot, process.env.WEBSITE_DIST || 'website/dist'));
const vault = summarizeDist('vault.zkace.io', path.resolve(repoRoot, process.env.VAULT_DIST || 'vault-app/dist'));

if (website.fileCount === 0 || vault.fileCount === 0) {
  console.error('ERROR: Build website/dist and vault-app/dist before generating a release manifest.');
  process.exit(1);
}

function requireAssets(surface, paths) {
  for (const file of paths) {
    if (!surface.files.some(entry => entry.path === file && entry.bytes > 0)) {
      throw new Error('Missing required build file ' + file);
    }
  }
}
requireAssets(website, ['index.html', 'manifest.json', 'favicon.svg', 'scanner.js', 'scanner.html', 'verification.html', 'faq.html', 'md.html']);
requireAssets(vault, ['index.html', 'favicon.svg', ...['sphincs', 'stark'].flatMap(scheme =>
  ['.js', '_bg.wasm'].map(suffix => 'wasm/' + scheme + '/zk_ace_' + scheme + '_wasm' + suffix))]);
const vaultDir = path.resolve(repoRoot, vault.dir);
const index = fs.readFileSync(path.join(vaultDir, 'index.html'), 'utf8');
const entry = index.match(/<script[^>]+src="\/(assets\/index-[^"]+\.js)"/)?.[1];
if (!entry) throw new Error('Missing vault entry script');
requireAssets(vault, [entry]);
const bundle = fs.readFileSync(path.join(vaultDir, entry), 'utf8');
const workers = vault.files.filter(file => /^assets\/crypto-worker-.*\.js$/.test(file.path));
if (workers.length !== 1 || !workers[0].bytes || !bundle.includes(path.basename(workers[0].path))) {
  throw new Error('Missing or mismatched crypto worker bundle');
}

const args = process.argv.slice(2);
const flags = new Map();
for (let i = 0; i < args.length; i++) {
  const flag = args[i];
  if (flags.has(flag)) throw new Error('Duplicate flag ' + flag);
  if (['--json', '--preview'].includes(flag)) flags.set(flag, true);
  else if (['--check','--rollback','--expect-sha256'].includes(flag) && args[i + 1] && !args[i + 1].startsWith('--')) {
    flags.set(flag, args[++i]);
  } else throw new Error('Unknown or incomplete release option ' + flag);
}
const rollback = flags.get('--rollback');
const pin = flags.get('--expect-sha256');
if (rollback && (flags.has('--check') || flags.has('--preview') || !pin)) {
  throw new Error('Use --rollback reviewed.json --expect-sha256 <independent digest> alone.');
}
const referenceFile = rollback || flags.get('--check');
if (pin && !referenceFile) throw new Error('Missing reference for --expect-sha256');
const preview = index.includes('<meta name="zkace-release-policy" content="preview">') &&
  index.split('name="zkace-release-policy"').length === 2;
if ((flags.has('--preview') || referenceFile) && !preview) {
  throw new Error('Missing preview policy marker or release-enabled vault. Rebuild in preview mode.');
}
if (flags.has('--preview') || flags.has('--check')) {
  const metadata = JSON.parse(fs.readFileSync(path.resolve(repoRoot, website.dir, 'manifest.json')));
  if (metadata.start_url !== '/scanner.html' || metadata.iconPath !== 'favicon.svg' || !metadata.name.includes('Preview')) {
    throw new Error('Scanner metadata no longer identifies the preview entry and icon');
  }
  for (const [surface, project] of [[website, 'website'], [vault, 'vault-app']]) {
    const publicAssets = walkSorted(path.join(repoRoot, project, 'public'));
    const approved = project === 'website'
      ? ['favicon.svg','hero.js','manifest.json','faq.html','md.html','scanner.html','scanner.js','verification.html']
      : ['favicon.svg', ...['sphincs','stark'].flatMap(scheme => {
        const base = 'wasm/' + scheme + '/';
        return [base + 'package.json', ...['.js','.d.ts','_bg.wasm','_bg.wasm.d.ts']
          .map(ext => base + 'zk_ace_' + scheme + '_wasm' + ext)];
      })];
    if (!isDeepStrictEqual(approved.sort(), publicAssets.map(f => f.path))) {
      throw new Error('Review changed public asset inventory for ' + project);
    }
    const expected = new Set(['index.html', ...approved]);
    if (project === 'vault-app') {
      expected.add(entry);
      expected.add(workers[0].path);
      const chunks = [...new Set(bundle.match(/ccip-[\w-]+\.js/g) || [])];
      for (const name of chunks) expected.add('assets/' + name);
    }
    for (const copy of publicAssets) {
      if (!surface.files.some(f => f.path === copy.path && f.sha256 === copy.sha256)) {
        throw new Error('Missing or stale public file in ' + project + ' build: ' + copy.path);
      }
    }
    requireAssets(surface, expected);
    for (const file of surface.files) {
      if (!expected.has(file.path)) throw new Error('Unexpected static file ' + file.path);
    }
  }
}
if (!preview) console.error('WARNING: Unmarked or release-enabled build. Inventory only. Preview check required.');

const manifest = {
  schema: 'zkace-v2-static-manifest/1',
  surfaces: { website, vault },
};

if (referenceFile) {
  const bytes = fs.readFileSync(referenceFile);
  if (pin && crypto.createHash('sha256').update(bytes).digest('hex') !== pin) {
    throw new Error('Reviewed manifest SHA-256 mismatch');
  }
  const reference = JSON.parse(bytes);
  if (reference.schema !== manifest.schema) throw new Error('Unexpected reference schema');
  for (const [name, surface] of Object.entries(manifest.surfaces)) {
    const expected = reference.surfaces?.[name];
    if (expected?.fileCount !== surface.fileCount || expected?.totalBytes !== surface.totalBytes ||
        expected?.manifestSha256 !== surface.manifestSha256 ||
        !isDeepStrictEqual(expected.files, surface.files)) {
      throw new Error('Build differs from the reference manifest for ' + name);
    }
  }
  console.error(rollback
    ? 'Rollback inventory only. Both prior previews match the pinned reference. Recheck current policy before serving.'
    : 'Preview policy, public files and both full inventories match the reference.');
}
if (process.argv.includes('--json')) {
  console.log(JSON.stringify(manifest, null, 2));
} else {
  for (const s of [website, vault]) {
    console.log(`${s.label}`);
    console.log(`  dir:            ${s.dir}`);
    console.log(`  files:          ${s.fileCount} (${s.totalBytes.toLocaleString()} bytes)`);
    console.log(`  manifestSha256: ${s.manifestSha256}`);
    for (const f of s.files) {
      console.log(`    ${f.sha256.slice(0, 16)}  ${String(f.bytes).padStart(9)} B  ${f.path}`);
    }
  }
}
