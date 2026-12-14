#!/usr/bin/env node
/**
 * Zero-dependency production static HTTP server for ZK-ACE v2:
 *   - Public website (website/dist)  -> WEBSITE_PORT (default 8880)
 *   - Vault app      (vault-app/dist) -> VAULT_PORT   (default 8881)
 *
 * Serves proper `application/wasm` MIME types, security headers, and strict
 * path-traversal prevention. Designed to sit behind the host's existing Docker
 * Caddy reverse proxy for zkace.io and vault.zkace.io.
 */

import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

const HOST = process.env.HOST || '0.0.0.0';
const WEBSITE_PORT = Number(process.env.WEBSITE_PORT || 8880);
const VAULT_PORT = Number(process.env.VAULT_PORT || 8881);

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.woff2': 'font/woff2',
};

function createStaticServer({ name, rootDir, spaFallback, extraHeaders = {} }) {
  const resolvedRoot = path.resolve(rootDir);

  const server = http.createServer((req, res) => {
    const method = req.method || 'GET';
    if (method !== 'GET' && method !== 'HEAD') {
      res.writeHead(405, { 'Content-Type': 'text/plain' });
      res.end('Method Not Allowed');
      return;
    }

    const reqUrl = new URL(req.url || '/', 'http://localhost');
    if (reqUrl.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, service: name, version: 'v2' }));
      return;
    }

    let pathname;
    try {
      pathname = decodeURIComponent(reqUrl.pathname);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain' });
      res.end('Bad Request');
      return;
    }

    if (pathname === '/') pathname = '/index.html';
    // Strip leading slash and prevent traversal
    const candidate = path.resolve(resolvedRoot, '.' + pathname);
    if (!candidate.startsWith(resolvedRoot + path.sep) && candidate !== resolvedRoot) {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('Forbidden');
      return;
    }

    let filePath = candidate;
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      const withHtml = candidate + '.html';
      if (fs.existsSync(withHtml) && fs.statSync(withHtml).isFile()) {
        filePath = withHtml;
      } else if (spaFallback) {
        filePath = path.join(resolvedRoot, 'index.html');
      } else {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not Found');
        return;
      }
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';
    const isHashedAsset = pathname.startsWith('/assets/');
    const cacheControl = isHashedAsset
      ? 'public, max-age=31536000, immutable'
      : pathname.startsWith('/wasm/') ? 'no-cache' : 'public, max-age=60, must-revalidate';

    const headers = {
      'Content-Type': contentType,
      'Cache-Control': cacheControl,
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      ...extraHeaders,
    };

    const stat = fs.statSync(filePath);
    headers['Content-Length'] = String(stat.size);

    res.writeHead(200, headers);
    if (method === 'HEAD') {
      res.end();
      return;
    }
    fs.createReadStream(filePath).pipe(res);
  });

  return server;
}

const websiteDir = path.join(repoRoot, 'website/dist');
const vaultDir = path.join(repoRoot, 'vault-app/dist');

if (!fs.existsSync(path.join(websiteDir, 'index.html'))) {
  console.error(`Missing ${websiteDir}/index.html — run 'npm --prefix website run build' first.`);
  process.exit(1);
}
if (!fs.existsSync(path.join(vaultDir, 'index.html'))) {
  console.error(`Missing ${vaultDir}/index.html — run 'npm --prefix vault-app run build' first.`);
  process.exit(1);
}

const websiteServer = createStaticServer({
  name: 'zkace-website',
  rootDir: websiteDir,
  spaFallback: false,
});

const vaultServer = createStaticServer({
  name: 'zkace-vault',
  rootDir: vaultDir,
  spaFallback: true,
});

websiteServer.listen(WEBSITE_PORT, HOST, () => {
  console.log(`[zkace-website] listening on http://${HOST}:${WEBSITE_PORT} -> ${websiteDir}`);
});

vaultServer.listen(VAULT_PORT, HOST, () => {
  console.log(`[zkace-vault]   listening on http://${HOST}:${VAULT_PORT} -> ${vaultDir}`);
});
