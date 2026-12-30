/**
 * Lazy HTTP router mounted on DSH `ctx.webServer` at prefix `/2fa/api`.
 * Every request is fail-closed gated by official DSH Web admission (`ctx.connection.admit`).
 *
 * Security invariant: NO listing or live-code endpoint ever returns raw Base32 secrets
 * or plaintext recovery codes. Explicit reveal (`/entries/:id/reveal`) and encrypted
 * backup export (`/backup/export`) are strictly audited.
 */
import { admitRequest, resolveConnectionHandle } from './admission.js';
import { appendAuditEntry, clearAuditEntries, readAuditEntries } from './audit-log.js';
import { generateStrongPassphrase } from './crypto.js';
import { parseBatchImportText } from './otp.js';
import { decodeQrFromPixels } from './qr-decode.js';
import { DEFAULT_GROUPS } from './vault-store.js';

export const API_PREFIX = '/2fa/api';

function sendJson(res, status, body) {
  if (res.headersSent) return;
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(JSON.stringify(body));
}

async function readJsonBody(req, maxBytes = 512 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      throw Object.assign(new Error('请求体过大'), { statusCode: 413, code: 'TFA_BODY_TOO_LARGE' });
    }
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (!text) return {};
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    throw Object.assign(new Error('无效的 JSON 请求体'), { statusCode: 400, code: 'TFA_INVALID_JSON' });
  }
}

function getSubPath(reqUrl) {
  const u = new URL(reqUrl || '/', 'http://127.0.0.1');
  const pathname = u.pathname.startsWith(API_PREFIX)
    ? u.pathname.slice(API_PREFIX.length) || '/'
    : u.pathname;
  return { pathname, searchParams: u.searchParams };
}

export function create2faApiHandler(ctx, sessionManager, deps = {}) {
  const admitFn = deps.admitRequest || admitRequest;
  const resolveHandleFn = deps.resolveConnectionHandle || resolveConnectionHandle;
  const nowFn = deps.now || (() => Date.now());
  const storeOpts = sessionManager.storeOpts;

  function buildOverviewPayload() {
    const status = sessionManager.getStatus();
    const cloudSync = sessionManager.getCloudSyncSummary();
    const audit = readAuditEntries(80, storeOpts);
    if (!status.unlocked) {
      return {
        ok: true,
        status,
        cloudSync,
        serverTimeMs: nowFn(),
        entries: [],
        groups: DEFAULT_GROUPS.map((name) => ({ name, count: 0 })),
        audit,
      };
    }
    const live = sessionManager.getLiveEntries(nowFn());
    return {
      ok: true,
      status,
      cloudSync,
      serverTimeMs: live.serverTimeMs,
      entries: live.entries,
      groups: live.groups,
      audit,
    };
  }

  return async function handle2faApi(req, res, peer) {
    // 1. Official DSH fail-closed Web admission gate
    if (!peer || typeof peer !== 'object') {
      const admission = admitFn(resolveHandleFn(ctx), req.headers);
      if (!admission.ok) {
        const status = 'rejected' in admission ? admission.rejected : 503;
        const msg = 'rejected' in admission
          ? (status === 401 ? 'unauthorized' : 'forbidden')
          : 'admission-unavailable';
        sendJson(res, status, { ok: false, code: status, error: msg });
        return;
      }
    }

    const method = String(req.method || 'GET').toUpperCase();
    const { pathname } = getSubPath(req.url);

    try {
      // GET /health
      if (method === 'GET' && pathname === '/health') {
        sendJson(res, 200, {
          ok: true,
          plugin: '@wgq/dsh-2fa',
          service: 'wgq2fa',
          contractVersion: 1,
        });
        return;
      }

      // GET /overview (alias /status)
      if (method === 'GET' && (pathname === '/overview' || pathname === '/status')) {
        await sessionManager.ensureReady();
        sendJson(res, 200, buildOverviewPayload());
        return;
      }

      // GET /codes — lightweight live OTP refresh
      if (method === 'GET' && pathname === '/codes') {
        await sessionManager.ensureReady();
        const status = sessionManager.getStatus();
        if (!status.unlocked) {
          sendJson(res, 200, {
            ok: true,
            unlocked: false,
            serverTimeMs: nowFn(),
            codes: {},
          });
          return;
        }
        const live = sessionManager.getLiveEntries(nowFn());
        const codes = {};
        for (const item of live.entries) {
          codes[item.id] = item.otp;
        }
        sendJson(res, 200, {
          ok: true,
          unlocked: true,
          serverTimeMs: live.serverTimeMs,
          codes,
        });
        return;
      }

      // POST /vault/unlock
      if (method === 'POST' && pathname === '/vault/unlock') {
        const body = await readJsonBody(req);
        await sessionManager.unlock({ passphrase: body.passphrase || '' });
        sendJson(res, 200, buildOverviewPayload());
        return;
      }

      // POST /vault/lock
      if (method === 'POST' && pathname === '/vault/lock') {
        const status = sessionManager.lock('manual');
        sendJson(res, 200, { ok: true, status });
        return;
      }

      // PUT /vault/policy
      if ((method === 'PUT' || method === 'POST') && pathname === '/vault/policy') {
        const body = await readJsonBody(req);
        await sessionManager.ensureReady();
        sessionManager.requireUnlocked();
        const policy = sessionManager.updatePolicy(body);
        sendJson(res, 200, { ok: true, policy, status: sessionManager.getStatus() });
        return;
      }

      // POST /vault/passphrase — set, change, or clear optional passphrase lock
      if (method === 'POST' && pathname === '/vault/passphrase') {
        const body = await readJsonBody(req);
        const status = await sessionManager.configurePassphrase({
          currentPassphrase: body.currentPassphrase || '',
          newPassphrase: body.newPassphrase || '',
          clear: Boolean(body.clear),
        });
        sendJson(res, 200, { ok: true, status });
        return;
      }

      // POST /passphrase/generate — CSPRNG passphrase helper for backup or vault lock
      if (method === 'POST' && pathname === '/passphrase/generate') {
        sendJson(res, 200, { ok: true, passphrase: generateStrongPassphrase() });
        return;
      }

      // POST /entries — create a new 2FA entry (manual or otpauth:// URI)
      if (method === 'POST' && pathname === '/entries') {
        const body = await readJsonBody(req);
        await sessionManager.ensureReady();
        const entry = sessionManager.addEntry(body);
        sendJson(res, 201, { ok: true, entry, ...buildOverviewPayload() });
        return;
      }

      // Routes under /entries/:id[/:action]
      const entryMatch = pathname.match(/^\/entries\/([^/]+)(?:\/([a-z-]+))?$/);
      if (entryMatch) {
        const entryId = decodeURIComponent(entryMatch[1]);
        const subAction = entryMatch[2] || '';

        await sessionManager.ensureReady();

        if (!subAction && method === 'PUT') {
          const body = await readJsonBody(req);
          const entry = sessionManager.updateEntry(entryId, body);
          sendJson(res, 200, { ok: true, entry, ...buildOverviewPayload() });
          return;
        }

        if (!subAction && method === 'DELETE') {
          sessionManager.deleteEntry(entryId);
          sendJson(res, 200, buildOverviewPayload());
          return;
        }

        if (subAction === 'favorite' && method === 'POST') {
          const entry = sessionManager.toggleFavorite(entryId);
          sendJson(res, 200, { ok: true, entry, ...buildOverviewPayload() });
          return;
        }

        if (subAction === 'hotp-next' && method === 'POST') {
          const entry = sessionManager.advanceHotp(entryId);
          sendJson(res, 200, { ok: true, entry, ...buildOverviewPayload() });
          return;
        }

        if (subAction === 'verify' && method === 'POST') {
          const body = await readJsonBody(req);
          const result = sessionManager.verifyCodeForEntry(entryId, body.code || body.token || '', {
            timeMs: nowFn(),
            window: body.window ?? 1,
          });
          sendJson(res, 200, { ok: true, ...result });
          return;
        }

        if (subAction === 'reveal' && method === 'POST') {
          const body = await readJsonBody(req);
          const revealed = sessionManager.revealEntry(entryId, {
            reason: body.reason || 'ui-reveal',
          });
          sendJson(res, 200, { ok: true, revealed });
          return;
        }

        if (subAction === 'recovery-toggle' && method === 'POST') {
          const body = await readJsonBody(req);
          const result = sessionManager.toggleRecoveryCode(entryId, String(body.codeId || ''));
          sendJson(res, 200, { ok: true, ...result, ...buildOverviewPayload() });
          return;
        }
      }

      // POST /qr/decode — decode QR code image pixels (grayscale luma / RGBA) into otpauth URI(s)
      if (method === 'POST' && pathname === '/qr/decode') {
        const body = await readJsonBody(req, 8 * 1024 * 1024);
        const decoded = decodeQrFromPixels(body);
        if (!decoded) {
          sendJson(res, 422, {
            ok: false,
            code: 'TFA_QR_NOT_FOUND',
            error: '未在图片中识别到有效二维码，请尽量裁剪靠近二维码主体或上传更清晰的截图',
          });
          return;
        }

        const rawText = decoded.data.trim();
        const parsed = parseBatchImportText(rawText);
        if (parsed.entries.length === 0) {
          sendJson(res, 422, {
            ok: false,
            code: 'TFA_QR_NOT_2FA',
            error: '已识别到二维码，但内容不是有效的 otpauth:// 或 Google Authenticator 2FA 迁移链接',
            rawPreview: rawText.slice(0, 64),
          });
          return;
        }

        appendAuditEntry({
          action: 'qr.decode',
          purpose: `parsed=${parsed.entries.length}`,
          ok: true,
        }, storeOpts);

        let preview = null;
        try {
          await sessionManager.ensureReady();
          if (sessionManager.getStatus().unlocked) {
            preview = sessionManager.previewBatchImport(rawText);
          }
        } catch {
          // preview is optional when vault is locked
        }

        sendJson(res, 200, {
          ok: true,
          rawText,
          count: parsed.entries.length,
          entries: parsed.entries,
          preview,
        });
        return;
      }

      // POST /import/parse — dry-run parse otpauth:// & otpauth-migration://
      if (method === 'POST' && pathname === '/import/parse') {
        const body = await readJsonBody(req);
        await sessionManager.ensureReady();
        const preview = sessionManager.previewBatchImport(body.text || '');
        sendJson(res, 200, { ok: true, preview });
        return;
      }

      // POST /import/commit — commit batch import
      if (method === 'POST' && pathname === '/import/commit') {
        const body = await readJsonBody(req);
        await sessionManager.ensureReady();
        const result = sessionManager.commitBatchImport(body.text || '', {
          group: body.group || '其他',
          skipDuplicates: body.skipDuplicates !== false,
        });
        sendJson(res, 200, { ok: true, importResult: result, ...buildOverviewPayload() });
        return;
      }

      // POST /backup/export — generate encrypted portable backup JSON
      if (method === 'POST' && pathname === '/backup/export') {
        const body = await readJsonBody(req);
        await sessionManager.ensureReady();
        const exported = await sessionManager.exportEncryptedBackup({
          passphrase: body.passphrase || '',
        });
        sendJson(res, 200, { ok: true, backup: exported });
        return;
      }

      // POST /backup/import — decrypt and merge encrypted portable backup JSON
      if (method === 'POST' && pathname === '/backup/import') {
        const body = await readJsonBody(req, 2 * 1024 * 1024);
        await sessionManager.ensureReady();
        const result = await sessionManager.importEncryptedBackup({
          backup: body.backup,
          passphrase: body.passphrase || '',
          skipDuplicates: body.skipDuplicates !== false,
        });
        sendJson(res, 200, { ok: true, importResult: result, ...buildOverviewPayload() });
        return;
      }

      // GET /cloud/status — wgq-auth shard channel status (never leaks passphrases)
      if (method === 'GET' && pathname === '/cloud/status') {
        await sessionManager.ensureReady();
        sendJson(res, 200, { ok: true, cloudSync: sessionManager.getCloudSyncSummary() });
        return;
      }

      // PUT /cloud/config — toggle cloud sync switches
      if ((method === 'PUT' || method === 'POST') && pathname === '/cloud/config') {
        const body = await readJsonBody(req);
        await sessionManager.ensureReady();
        sessionManager.requireUnlocked();
        const cloudSync = sessionManager.updateCloudSyncConfig(body);
        sendJson(res, 200, { ok: true, cloudSync });
        return;
      }

      // POST /cloud/secondary-passphrase — configure or clear optional 2FA secondary passphrase
      if (method === 'POST' && pathname === '/cloud/secondary-passphrase') {
        const body = await readJsonBody(req);
        const result = await sessionManager.configureCloudSecondaryPassphrase({
          mode: body.mode === 'auth-shared' ? 'auth-shared' : 'double-encrypted',
          currentPassphrase: body.currentPassphrase || '',
          newPassphrase: body.newPassphrase || '',
          rememberLocally: body.rememberLocally !== false,
        });
        sendJson(res, 200, { ok: true, ...result, ...buildOverviewPayload() });
        return;
      }

      // POST /cloud/unlock-remote — unlock & restore double-encrypted remote shard on a new device
      if (method === 'POST' && pathname === '/cloud/unlock-remote') {
        const body = await readJsonBody(req);
        const syncResult = await sessionManager.unlockCloudRemote({
          passphrase: body.passphrase || '',
          rememberLocally: body.rememberLocally !== false,
        });
        sendJson(res, 200, { ok: true, syncResult, ...buildOverviewPayload() });
        return;
      }

      // POST /cloud/forget-passphrase — clear locally remembered secondary passphrase
      if (method === 'POST' && pathname === '/cloud/forget-passphrase') {
        await sessionManager.ensureReady();
        sessionManager.requireUnlocked();
        const cloudSync = sessionManager.forgetSavedSecondaryPassphrase();
        sendJson(res, 200, { ok: true, cloudSync });
        return;
      }

      // POST /cloud/sync — sync/pull/push encrypted dsh-2fa.enc.json shard via wgq-auth
      if (method === 'POST' && pathname === '/cloud/sync') {
        const body = await readJsonBody(req);
        const allowedModes = new Set(['sync', 'pull', 'push', 'pull-if-newer', 'force-push', 'force-pull']);
        const mode = allowedModes.has(body.mode) ? body.mode : 'sync';
        const syncResult = await sessionManager.syncWithAuth({
          mode,
          passphraseOverride: body.passphrase || '',
        });
        sendJson(res, 200, { ok: true, syncResult, ...buildOverviewPayload() });
        return;
      }

      // DELETE /audit — clear audit log
      if (method === 'DELETE' && pathname === '/audit') {
        await sessionManager.ensureReady();
        sessionManager.requireUnlocked();
        clearAuditEntries(storeOpts);
        sendJson(res, 200, buildOverviewPayload());
        return;
      }

      sendJson(res, 404, { ok: false, code: 'TFA_ROUTE_NOT_FOUND', error: `未找到接口: ${method} ${pathname}` });
    } catch (err) {
      const status = Number(err?.statusCode) || 500;
      sendJson(res, status, {
        ok: false,
        code: err?.code || 'TFA_ERROR',
        error: err?.message || '服务器内部错误',
      });
    }
  };
}
