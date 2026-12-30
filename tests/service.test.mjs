import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { readAuditEntries } from '../lib/audit-log.js';
import { createWgq2faService } from '../lib/service.js';
import { TotpVaultSessionManager } from '../lib/session-manager.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };
const SECRET_A = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'wgq-2fa-svc-'));
}

test('wgq2fa Cordis service enforces policy, consumer whitelist, lock state, and zero secret leaks', async () => {
  const dataDir = makeTempDir();
  const mgr = new TotpVaultSessionManager({ dataDir, kdfParams: FAST_KDF });
  const svc = createWgq2faService(mgr);

  try {
    await mgr.ensureReady();
    const restricted = mgr.addEntry({
      issuer: 'GitHub',
      account: 'alice',
      secret: SECRET_A,
      group: '开发',
      allowedConsumers: ['@wgq/dsh-github'],
      recoveryCodes: 'TOP-SECRET-RC-99',
    });

    // listEntries returns metadata only (never secret or recovery codes)
    const listed = svc.listEntries({ issuer: 'git' });
    assert.equal(listed.length, 1);
    assert.equal('secret' in listed[0], false);
    assert.equal('recoveryCodes' in listed[0], false);
    assert.equal(svc.listEntries({ consumer: '@wgq/other' }).length, 0);
    assert.equal(svc.listEntries({ consumer: '@wgq/dsh-github' }).length, 1);

    // Allowed UI consumer succeeds
    const gen = await svc.generateCode(restricted.id, {
      consumer: '@wgq/dsh-github',
      purpose: 'gh-login',
      origin: 'ui',
    });
    assert.equal(gen.code.length, 6);
    assert.equal('secret' in gen, false);

    // Non-whitelisted consumer blocked
    await assert.rejects(
      () => svc.generateCode(restricted.id, { consumer: '@wgq/rogue', origin: 'ui' }),
      (err) => err.code === 'TFA_FORBIDDEN_CONSUMER',
    );

    // Agent origin blocked by default
    await assert.rejects(
      () => svc.generateCode(restricted.id, { consumer: '@wgq/dsh-github', origin: 'agent' }),
      (err) => err.code === 'TFA_FORBIDDEN_ORIGIN',
    );

    // After enabling allowAgentGenerate policy, whitelisted agent succeeds
    mgr.updatePolicy({ allowAgentGenerate: true });
    const agentGen = await svc.generateCode(restricted.id, { consumer: '@wgq/dsh-github', origin: 'agent' });
    assert.equal(agentGen.code.length, 6);

    const verified = await svc.verifyCode(restricted.id, agentGen.code, { consumer: '@wgq/dsh-github', origin: 'agent' });
    assert.equal(verified.valid, true);

    // Locked vault blocks code generation
    mgr.lock('manual');
    assert.deepEqual(svc.listEntries(), []);
    await assert.rejects(
      () => svc.generateCode(restricted.id, { consumer: '@wgq/dsh-github', origin: 'ui' }),
      (err) => err.code === 'TFA_LOCKED',
    );

    // Audit log recorded denials and grants without ever storing secret or OTP code
    const audit = readAuditEntries(50, { dataDir });
    const auditText = JSON.stringify(audit);
    assert.ok(audit.some((r) => r.errorCode === 'TFA_FORBIDDEN_CONSUMER'));
    assert.ok(audit.some((r) => r.errorCode === 'TFA_FORBIDDEN_ORIGIN'));
    assert.ok(audit.some((r) => r.errorCode === 'TFA_LOCKED'));
    assert.ok(!auditText.includes(SECRET_A));
    assert.ok(!auditText.includes('TOP-SECRET-RC-99'));
    assert.ok(!auditText.includes(gen.code));
  } finally {
    mgr.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
