import { defineConfig, loadEnv, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

// Production builds ship a Content-Security-Policy: the app is fully
// self-contained, so scripts, fonts and images may only come from its own
// origin. The one network destination it may ever reach is the Claude API,
// and only for the optional live mentor in the triage drill, which uses a key
// the learner supplies. Build with VITE_GARRISON_AI=off to remove that feature
// and forbid every connection. (Build-only, because the dev server relies on
// inline scripts for hot reload.)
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
  const ai = (process.env.VITE_GARRISON_AI ?? loadEnv(mode, process.cwd(), 'VITE_').VITE_GARRISON_AI) !== 'off';
  return {
    plugins: [react(), cspMeta(ai)],
    resolve: { alias: { '@': path.resolve(__dirname, 'src') } },
    server: { port: 5180 },
  };
});
