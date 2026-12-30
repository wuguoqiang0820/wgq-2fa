import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { apply as applyPlugin } from '../index.js';
import { API_PREFIX, create2faApiHandler } from '../lib/api-router.js';
import { TotpVaultSessionManager } from '../lib/session-manager.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };
const SECRET_A = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const SECRET_B = 'JBSWY3DPEHPK3PXP';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'wgq-2fa-api-'));
}

async function invoke(handler, method, subPath, body = null, { peer = { id: 'test-peer' }, headers = {} } = {}) {
  const payload = body === null ? '' : JSON.stringify(body);
  const req = Readable.from(payload ? [Buffer.from(payload, 'utf8')] : []);
  req.method = method;
  req.url = `${API_PREFIX}${subPath}`;
  req.headers = headers;

  let statusCode = 200;
  let resHeaders = {};
  let rawBody = '';
  const res = {
    headersSent: false,
    writeHead(code, hdrs) {
      statusCode = code;
      resHeaders = hdrs || {};
      this.headersSent = true;
    },
    end(chunk) {
      if (chunk) rawBody += String(chunk);
    },
  };

  await handler(req, res, peer);
  return {
    status: statusCode,
    headers: resHeaders,
    raw: rawBody,
    json: rawBody ? JSON.parse(rawBody) : null,
  };
}

test('API router enforces fail-closed DSH Web admission when peer is missing', async () => {
  const dataDir = makeTempDir();
  const mgr = new TotpVaultSessionManager({ dataDir, kdfParams: FAST_KDF });
  const handler = create2faApiHandler({}, mgr);

  try {
    const res = await invoke(handler, 'GET', '/overview', null, { peer: null });
    assert.equal(res.status, 503);
    assert.equal(res.json.ok, false);

    // Rejected admission (401)
    const deniedHandler = create2faApiHandler(
      { get: (k) => (k === 'connection' ? { admit: () => ({ rejection: 401 }) } : undefined) },
      mgr,
    );
    const res401 = await invoke(deniedHandler, 'GET', '/overview', null, { peer: null });
    assert.equal(res401.status, 401);
  } finally {
    mgr.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('API router supports full 2FA HTTP lifecycle and NEVER leaks secrets in overview/codes', async () => {
  const dataDir = makeTempDir();
  const mgr = new TotpVaultSessionManager({ dataDir, kdfParams: FAST_KDF });
  const fixedNow = 1700000010000;
  const handler = create2faApiHandler({}, mgr, { now: () => fixedNow });

  try {
    const health = await invoke(handler, 'GET', '/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.service, 'wgq2fa');

    // Create entry
    const created = await invoke(handler, 'POST', '/entries', {
      issuer: 'GitHub',
      account: 'alice',
      secret: SECRET_A,
      group: '开发',
      recoveryCodes: 'RC-ALPHA-1\nRC-BETA-2',
    });
    assert.equal(created.status, 201);
    const entryId = created.json.entry.id;
    assert.ok(!created.raw.includes(SECRET_A));
    assert.ok(!created.raw.includes('RC-ALPHA-1'));

    // Overview & /codes never leak secret or recovery codes
    const ov = await invoke(handler, 'GET', '/overview');
    assert.equal(ov.status, 200);
    assert.equal(ov.json.entries.length, 1);
    assert.ok(!ov.raw.includes(SECRET_A));
    assert.ok(!ov.raw.includes('RC-ALPHA-1'));

    const codesRes = await invoke(handler, 'GET', '/codes');
    assert.equal(codesRes.status, 200);
    assert.equal(codesRes.json.codes[entryId].code, ov.json.entries[0].otp.code);
    assert.ok(!codesRes.raw.includes(SECRET_A));

    // Verify endpoint
    const ver = await invoke(handler, 'POST', `/entries/${entryId}/verify`, { code: codesRes.json.codes[entryId].code });
    assert.equal(ver.status, 200);
    assert.equal(ver.json.valid, true);

    // Reveal & toggle recovery code
    const rev = await invoke(handler, 'POST', `/entries/${entryId}/reveal`, { reason: 'test' });
    assert.equal(rev.status, 200);
    assert.equal(rev.json.revealed.secret, SECRET_A);
    const rcId = rev.json.revealed.recoveryCodes[0].id;

    const tog = await invoke(handler, 'POST', `/entries/${entryId}/recovery-toggle`, { codeId: rcId });
    assert.equal(tog.status, 200);
    assert.equal(tog.json.entry.recoverySummary.remaining, 1);

    // Batch import parse & commit
    const rawImport = `otpauth://totp/Cloudflare:ops?secret=${SECRET_B}&issuer=Cloudflare`;
    const parsed = await invoke(handler, 'POST', '/import/parse', { text: rawImport });
    assert.equal(parsed.status, 200);
    assert.equal(parsed.json.preview.summary.newCount, 1);

    const committed = await invoke(handler, 'POST', '/import/commit', { text: rawImport, group: '云服务' });
    assert.equal(committed.status, 200);
    assert.equal(committed.json.importResult.added, 1);
    assert.equal(committed.json.entries.length, 2);

    // Backup export & lock/unlock
    const genPass = await invoke(handler, 'POST', '/passphrase/generate', {});
    assert.equal(genPass.status, 200);
    const backup = await invoke(handler, 'POST', '/backup/export', { passphrase: genPass.json.passphrase });
    assert.equal(backup.status, 200);
    assert.equal(backup.json.backup.count, 2);

    const lockRes = await invoke(handler, 'POST', '/vault/lock', {});
    assert.equal(lockRes.json.status.unlocked, false);

    const unlockRes = await invoke(handler, 'POST', '/vault/unlock', {});
    assert.equal(unlockRes.json.status.unlocked, true);

    // Delete entry
    const del = await invoke(handler, 'DELETE', `/entries/${entryId}`);
    assert.equal(del.status, 200);
    assert.equal(del.json.entries.length, 1);

    // Re-import encrypted backup restores deleted entry
    const reimp = await invoke(handler, 'POST', '/backup/import', {
      backup: backup.json.backup.envelope,
      passphrase: genPass.json.passphrase,
    });
    assert.equal(reimp.status, 200);
    assert.equal(reimp.json.importResult.added, 1);
    assert.equal(reimp.json.importResult.skipped, 1);
  } finally {
    mgr.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('DSH host entry index.js registers wgq2fa service, /2fa/api route, and cleans up on dispose', async () => {
  const dataDir = makeTempDir();
  const provided = new Map();
  const routes = [];
  const cleanups = [];

  const mockCtx = {
    provide(key, val) {
      provided.set(key, val);
      return () => provided.delete(key);
    },
    effect(fn) {
      const cleanup = fn();
      if (typeof cleanup === 'function') cleanups.push(cleanup);
    },
    inject(deps, cb) {
      if (deps.includes('webServer')) {
        cb({
          get: (k) => (k === 'webServer' ? {
            register(route) {
              routes.push(route);
              return () => {};
            },
          } : undefined),
          effect(fn) {
            const cleanup = fn();
            if (typeof cleanup === 'function') cleanups.push(cleanup);
          },
        });
      }
    },
  };

  try {
    applyPlugin(mockCtx, { dataDir });
    assert.ok(provided.has('wgq2fa'));
    assert.equal(routes.length, 1);
    assert.equal(routes[0].path, API_PREFIX);
    assert.equal(routes[0].auth, 'required');

    // Run disposers
    for (const fn of cleanups) fn();
    assert.equal(provided.has('wgq2fa'), false);
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
