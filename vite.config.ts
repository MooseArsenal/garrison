import { defineConfig, loadEnv, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

// Production builds ship a Content-Security-Policy: the app is fully
// self-contained, so scripts, fonts and images may only come from its own
// origin, and by default it may connect to nothing at all (connect-src 'none').
//
// The optional live mentor in the triage drill ("Ask the senior") is opt-in:
// build with VITE_GARRISON_AI=on (also 1 / true) to compile it in. Only then
// does the policy allow the one destination it needs, the Claude API, reached
// with a key the learner supplies. (The CSP is build-only, because the dev
// server relies on inline scripts for hot reload.)
const csp = (ai: boolean) => [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self' data:",
  ai ? "connect-src https://api.anthropic.com" : "connect-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');

const cspMeta = (ai: boolean): Plugin => ({
  name: 'garrison-csp',
  apply: 'build',
  transformIndexHtml: () => [
    { tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: csp(ai) }, injectTo: 'head-prepend' },
  ],
});

export default defineConfig(({ mode }) => {
  const flag = process.env.VITE_GARRISON_AI ?? loadEnv(mode, process.cwd(), 'VITE_').VITE_GARRISON_AI ?? '';
  const ai = ['on', '1', 'true'].includes(flag.trim().toLowerCase());
  return {
    plugins: [react(), cspMeta(ai)],
    // One compile-time constant drives both the code and the CSP, so they
    // cannot disagree. `false` lets the bundler drop the mentor chat and SDK.
    define: { __GARRISON_AI__: JSON.stringify(ai) },
    resolve: { alias: { '@': path.resolve(__dirname, 'src') } },
    server: { port: 5180 },
  };
});
