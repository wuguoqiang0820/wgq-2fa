import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { TotpVaultSessionManager } from '../lib/session-manager.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };
const SECRET_A = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const SECRET_B = 'JBSWY3DPEHPK3PXP';

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'wgq-2fa-vault-'));
}

test('local-seal vault auto-initializes, stores only ciphertext on disk, and supports full entry & recovery lifecycle', async () => {
  const dataDir = makeTempDir();
  const mgr = new TotpVaultSessionManager({ dataDir, kdfParams: FAST_KDF });

  try {
    const status = await mgr.ensureReady();
    assert.equal(status.unlocked, true);
    assert.equal(status.protectionMode, 'local-seal');

    // Add TOTP entry with recovery codes
    const added = mgr.addEntry({
      issuer: 'GitHub',
      account: 'alice@example.com',
      secret: SECRET_A,
      group: '开发',
      tags: 'work, git',
      recoveryCodes: 'REC-1111\nREC-2222',
      favorite: true,
    });
    assert.equal(added.issuer, 'GitHub');
    assert.equal(added.otp.code.length, 6);
    assert.equal(added.recoverySummary.total, 2);
    assert.equal(added.recoverySummary.remaining, 2);
    assert.equal('secret' in added, false);

    // Ensure disk file never contains plaintext secret or recovery codes
    const rawVaultFile = fs.readFileSync(path.join(dataDir, 'vault.enc.json'), 'utf8');
    assert.ok(!rawVaultFile.includes(SECRET_A));
    assert.ok(!rawVaultFile.includes('REC-1111'));
    assert.ok(!rawVaultFile.includes('alice@example.com'));

    // Verify code against entry
    const verified = mgr.verifyCodeForEntry(added.id, added.otp.code);
    assert.equal(verified.valid, true);
    assert.equal(verified.delta, 0);

    // Reveal entry & toggle recovery code used state
    const revealed = mgr.revealEntry(added.id);
    assert.equal(revealed.secret, SECRET_A);
    assert.ok(revealed.otpauthUri.startsWith('otpauth://totp/'));
    assert.equal(revealed.recoveryCodes.length, 2);

    const toggled = mgr.toggleRecoveryCode(added.id, revealed.recoveryCodes[0].id);
    assert.equal(toggled.entry.recoverySummary.remaining, 1);

    // Update metadata without passing secret -> preserves existing secret
    const updated = mgr.updateEntry(added.id, { note: 'Primary account' });
    assert.equal(updated.note, 'Primary account');
    assert.equal(mgr.revealEntry(added.id).secret, SECRET_A);

    // Add HOTP entry and advance counter
    const hotp = mgr.addEntry({
      uri: `otpauth://hotp/CorpVPN:alice?secret=${SECRET_A}&issuer=CorpVPN&counter=0`,
    });
    assert.equal(hotp.type, 'hotp');
    assert.equal(hotp.otp.code, '755224'); // RFC 4226 counter 0
    const nextHotp = mgr.advanceHotp(hotp.id);
    assert.equal(nextHotp.counter, 1);
    assert.equal(nextHotp.otp.code, '287082'); // RFC 4226 counter 1

    // Lock clears memory & blocks access; unlock restores cleanly
    mgr.lock('manual');
    assert.equal(mgr.getStatus().unlocked, false);
    assert.throws(() => mgr.getLiveEntries(), /已暂停锁定/);

    await mgr.unlock();
    assert.equal(mgr.getStatus().unlocked, true);
    assert.equal(mgr.getLiveEntries().entries.length, 2);
  } finally {
    mgr.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

test('passphrase protection mode persists across restarts and portable encrypted backup migrates across vaults', async () => {
  const dir1 = makeTempDir();
  const dir2 = makeTempDir();
  const mgr1 = new TotpVaultSessionManager({ dataDir: dir1, kdfParams: FAST_KDF });

  try {
    await mgr1.ensureReady();
    mgr1.addEntry({ issuer: 'AWS', account: 'root', secret: SECRET_A, group: '云服务' });

    // Enable passphrase lock
    const lockedStatus = await mgr1.configurePassphrase({ newPassphrase: 'MyVaultPass#2026' });
    assert.equal(lockedStatus.protectionMode, 'passphrase');

    // Batch import preview & commit with deduplication
    const batchText = [
      `otpauth://totp/AWS:dup?secret=${SECRET_A}&issuer=AWS`,
      `otpauth://totp/Cloudflare:ops?secret=${SECRET_B}&issuer=Cloudflare`,
    ].join('\n');
    const preview = mgr1.previewBatchImport(batchText);
    assert.equal(preview.summary.totalParsed, 2);
    assert.equal(preview.summary.duplicateCount, 1);
    assert.equal(preview.summary.newCount, 1);

    const committed = mgr1.commitBatchImport(batchText, { group: '云服务', skipDuplicates: true });
    assert.equal(committed.added, 1);
    assert.equal(committed.skipped, 1);

    // Export portable encrypted backup
    const exported = await mgr1.exportEncryptedBackup({ passphrase: 'BackupPass#2026' });
    assert.equal(exported.count, 2);
    mgr1.dispose();

    // Fresh manager on dir1 must stay locked until correct passphrase is provided
    const mgr1Reloaded = new TotpVaultSessionManager({ dataDir: dir1, kdfParams: FAST_KDF });
    try {
      const st = await mgr1Reloaded.ensureReady();
      assert.equal(st.unlocked, false);
      assert.equal(st.protectionMode, 'passphrase');
      await assert.rejects(() => mgr1Reloaded.unlock({ passphrase: 'WrongPass#2026' }), /口令错误/);
      await mgr1Reloaded.unlock({ passphrase: 'MyVaultPass#2026' });
      assert.equal(mgr1Reloaded.getLiveEntries().entries.length, 2);

      // Clear passphrase back to local-seal
      const cleared = await mgr1Reloaded.configurePassphrase({ currentPassphrase: 'MyVaultPass#2026', clear: true });
      assert.equal(cleared.protectionMode, 'local-seal');
    } finally {
      mgr1Reloaded.dispose();
    }

    // Restore portable encrypted backup into brand-new vault dir2
    const mgr2 = new TotpVaultSessionManager({ dataDir: dir2, kdfParams: FAST_KDF });
    try {
      await mgr2.ensureReady();
      const restored = await mgr2.importEncryptedBackup({
        backup: exported.envelope,
        passphrase: 'BackupPass#2026',
      });
      assert.equal(restored.added, 2);
      assert.equal(mgr2.getLiveEntries().entries.length, 2);
    } finally {
      mgr2.dispose();
    }
  } finally {
    mgr1.dispose();
    fs.rmSync(dir1, { recursive: true, force: true });
    fs.rmSync(dir2, { recursive: true, force: true });
  }
});
