import { defineConfig } from 'vite';

let releaseEnabled = false;

export default defineConfig({
  plugins: [{
    name: 'vault-release-policy',
    apply: 'build',
    configResolved(config) {
      for (const [key, value] of Object.entries(config.env)) {
        if (!/^VITE_(RPC|BUNDLER|PAYMASTER)_(ARBITRUM|BASE|OPTIMISM|ETHEREUM)$/.test(key) || !value.trim()) continue;
        let url: URL;
        try {
          url = new URL(value);
        } catch {
          throw new Error('Invalid public endpoint for ' + key);
        }
        if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
          throw new Error('Expected a public HTTPS endpoint without credentials or fragments for ' + key);
        }
      }
      releaseEnabled = config.env.VITE_ALLOW_LIVE_DEPOSITS === 'true';
    },
    transformIndexHtml() {
      return [{
        tag: 'meta',
        attrs: { name: 'zkace-release-policy', content: releaseEnabled ? 'release-enabled' : 'preview' },
        injectTo: 'head',
      }];
    },
  }],
  root: '.',
  worker: {
    format: 'es',
  },
  build: {
    outDir: 'dist',
    target: 'esnext',
  },
});
