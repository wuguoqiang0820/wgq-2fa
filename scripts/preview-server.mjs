#!/usr/bin/env node
/**
 * Standalone local preview server for @wgq/dsh-2fa (127.0.0.1 only).
 * Mounts the real `/2fa/api` handler and loads `client.js` inside a lightweight DSH slot shim.
 *
 * Usage:
 *   npm run preview
 *   PORT=4280 DSH_2FA_DIR=/tmp/wgq-2fa-preview npm run preview
 */
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { API_PREFIX, create2faApiHandler } from '../lib/api-router.js';
import { TotpVaultSessionManager } from '../lib/session-manager.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PORT = Number(process.env.PORT || 4280);
const HOST = '127.0.0.1';

const sessionManager = new TotpVaultSessionManager({
  dataDir: process.env.DSH_2FA_DIR || undefined,
});
const apiHandler = create2faApiHandler({}, sessionManager);

const PREVIEW_HTML = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>@wgq/dsh-2fa · 本地预览</title>
  <style>
    html, body { margin: 0; padding: 0; background: var(--wb-bg, #f6f7f9); color: var(--wb-text-1, #181d27); }
    .preview-bar {
      display: flex; align-items: center; justify-content: space-between;
      padding: 8px 16px; border-bottom: 1px solid rgba(148,163,184,0.22);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; font-size: 12px;
      background: var(--wb-surface-1, #fff);
    }
    .preview-bar button {
      border: 1px solid rgba(148,163,184,0.35); border-radius: 6px; padding: 4px 10px;
      background: transparent; color: inherit; cursor: pointer; font-size: 12px;
    }
  </style>
</head>
<body>
  <div class="preview-bar">
    <span><strong>@wgq/dsh-2fa</strong> · 独立预览模式 (127.0.0.1:${PORT})</span>
    <button id="theme-toggle" type="button">切换明/暗主题</button>
  </div>
  <div id="app"></div>
  <script type="module">
    import React from 'https://esm.sh/react@18.3.1';
    import { createRoot } from 'https://esm.sh/react-dom@18.3.1/client';

    document.getElementById('theme-toggle').addEventListener('click', () => {
      const cur = document.documentElement.getAttribute('data-theme');
      document.documentElement.setAttribute('data-theme', cur === 'dark' ? 'light' : 'dark');
    });

    let PanelComp = null;
    window.__ModuleLoader__ = {
      load({ factory }) {
        const mod = factory((name) => {
          if (name === 'react') return React;
          throw new Error('Unexpected require: ' + name);
        });
        PanelComp = mod.TwoFactorWorkbenchPanel;
      },
    };

    const src = await fetch('/client.js').then((r) => r.text());
    new Function(src)();

    const root = createRoot(document.getElementById('app'));
    root.render(React.createElement(PanelComp));
  </script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  const urlPath = new URL(req.url || '/', `http://${HOST}:${PORT}`).pathname;
  if (urlPath.startsWith(API_PREFIX)) {
    await apiHandler(req, res, { id: 'local-preview-peer' });
    return;
  }
  if (urlPath === '/client.js') {
    res.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store' });
    res.end(fs.readFileSync(path.join(ROOT, 'client.js'), 'utf8'));
    return;
  }
  if (urlPath === '/' || urlPath === '/index.html') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
    res.end(PREVIEW_HTML);
    return;
  }
  res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
  res.end('Not found');
});

server.listen(PORT, HOST, () => {
  console.log(`[@wgq/dsh-2fa] Preview running at http://${HOST}:${PORT}/`);
});

process.on('SIGINT', () => {
  sessionManager.dispose();
  server.close(() => process.exit(0));
});
