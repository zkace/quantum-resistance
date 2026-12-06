#!/usr/bin/env node
// Read-only SHA-256 release manifest generator for ZK-ACE v2 static builds
// (`website/dist` and `vault-app/dist`). Helps operators verify exact bytes
// synced into Caddy's static staging roots without modifying hosting config.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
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
    }
  }
  return out.sort((a, b) => a.path.localeCompare(b.path));
}

function summarizeDist(label, dir) {
  const files = walkSorted(dir);
  const rootHash = crypto
    .createHash('sha256')
    .update(files.map((f) => `${f.sha256}  ${f.path}\n`).join(''))
    .digest('hex');
  return {
    label,
    dir: path.relative(repoRoot, dir),
    fileCount: files.length,
    totalBytes: files.reduce((acc, f) => acc + f.bytes, 0),
    manifestSha256: rootHash,
    files,
  };
}

const website = summarizeDist('zkace.io (website/dist)', path.join(repoRoot, 'website/dist'));
const vault = summarizeDist('vault.zkace.io (vault-app/dist)', path.join(repoRoot, 'vault-app/dist'));

if (website.fileCount === 0 || vault.fileCount === 0) {
  console.error('ERROR: Build website/dist and vault-app/dist before generating a release manifest.');
  process.exit(1);
}

const manifest = {
  schema: 'zkace-v2-static-manifest/1',
  surfaces: { website, vault },
};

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
