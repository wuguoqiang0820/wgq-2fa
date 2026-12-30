import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { API_PREFIX, create2faApiHandler } from '../lib/api-router.js';
import { TotpVaultSessionManager } from '../lib/session-manager.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };
const SECRET_A = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const SECRET_B = 'JBSWY3DPEHPK3PXP';
const SECRET_C = 'NB2W45DFOIZA====';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeMockWgqAuthChannel(remoteShards) {
  let seq = 0;
  return {
    version: 1,
    getStatus() {
      return { unlocked: true, githubSync: { configured: true, ready: true, repoUrl: 'github://alice/vault' } };
    },
    getShardChannelStatus() {
      return {
        ready: true,
        unlocked: true,
        configured: true,
        repoPrivateVerified: true,
        repoUrl: 'github://alice/vault',
        branch: 'main',
        githubLogin: 'alice',
        baseFilePath: 'vault.enc.json',
      };
    },
    async pullPluginShard(namespace) {
      const filePath = `dsh-${namespace}.enc.json`;
      const row = remoteShards.get(filePath);
      if (!row) {
        return { exists: false, sha: '', filePath, namespace, revision: 0, updatedAt: null, data: null };
      }
      return {
        exists: true,
        sha: row.sha,
        filePath,
        namespace,
        revision: row.revision,
        updatedAt: row.updatedAt,
        data: structuredClone(row.data),
      };
    },
    async pushPluginShard(namespace, dataObj, options = {}) {
      const filePath = `dsh-${namespace}.enc.json`;
      const existing = remoteShards.get(filePath);
      if (existing && !options.force && options.expectedSha !== existing.sha) {
        const err = new Error('SHA 冲突');
        err.code = 'AUTH_GITHUB_CONFLICT';
        err.statusCode = 409;
        throw err;
      }
      seq += 1;
      const sha = `shard-sha-${seq}`;
      const revision = Number(options.revision || 1);
      remoteShards.set(filePath, {
        sha,
        revision,
        updatedAt: new Date().toISOString(),
        data: structuredClone(dataObj),
      });
      return { ok: true, sha, commitSha: `commit-${seq}`, branch: 'main', filePath, namespace, revision };
    },
  };
}

async function invoke(handler, method, subPath, body = null) {
  const payload = body === null ? '' : JSON.stringify(body);
  const req = Readable.from(payload ? [Buffer.from(payload, 'utf8')] : []);
  req.method = method;
  req.url = `${API_PREFIX}${subPath}`;
  req.headers = {};

  let statusCode = 200;
  let rawBody = '';
  const res = {
    headersSent: false,
    writeHead(code) {
      statusCode = code;
      this.headersSent = true;
    },
    end(chunk) {
      if (chunk) rawBody += String(chunk);
    },
  };
  await handler(req, res, { id: 'cloud-test-peer' });
  return { status: statusCode, raw: rawBody, json: rawBody ? JSON.parse(rawBody) : null };
}

test('auth-shared independent shard syncs across two devices with tombstone merge, HOTP monotonic counter, and sticky recovery codes', async () => {
  const dirA = makeTempDir('wgq-2fa-devA-');
  const dirB = makeTempDir('wgq-2fa-devB-');
  const remoteShards = new Map();
  const mockAuth = makeMockWgqAuthChannel(remoteShards);

  const devA = new TotpVaultSessionManager({ dataDir: dirA, kdfParams: FAST_KDF, authService: mockAuth });
  const devB = new TotpVaultSessionManager({ dataDir: dirB, kdfParams: FAST_KDF, authService: mockAuth });

  try {
    await devA.ensureReady();
    const ghEntry = devA.addEntry({
      issuer: 'GitHub',
      account: 'alice',
      secret: SECRET_A,
      recoveryCodes: 'RC-1\nRC-2',
    });
    const hotpEntry = devA.addEntry({
      issuer: 'CorpVPN',
      account: 'alice',
      type: 'hotp',
      secret: SECRET_B,
      counter: 2,
      recoveryCodes: 'VPN-RC-1\nVPN-RC-2',
    });
    await devA.flushPendingSync();
    assert.ok(remoteShards.has('dsh-2fa.enc.json'));

    // Brand-new Device B restores automatically on open (`pull-if-newer`)
    await devB.ensureReady();
    const pulledB = await devB.syncWithAuth({ mode: 'pull-if-newer' });
    assert.equal(pulledB.ok, true);
    assert.equal(pulledB.direction, 'pull');
    assert.equal(devB.getLiveEntries().entries.length, 2);

    // Pause auto-sync on both to simulate concurrent offline edits
    devA.updateCloudSyncConfig({ autoSyncOnWrite: false });
    devB.updateCloudSyncConfig({ autoSyncOnWrite: false });

    // Device A: advance HOTP counter to 4, mark VPN-RC-1 used, add entry C
    devA.advanceHotp(hotpEntry.id);
    devA.advanceHotp(hotpEntry.id);
    const revVpnA = devA.revealEntry(hotpEntry.id);
    devA.toggleRecoveryCode(hotpEntry.id, revVpnA.recoveryCodes[0].id);
    devA.addEntry({ issuer: 'Cloudflare', account: 'ops', secret: SECRET_C });
    await devA.syncWithAuth({ mode: 'push' });

    // Device B (stale remoteSha): deletes GitHub entry -> push hits 409 -> auto pulls, merges, and converges
    devB.deleteEntry(ghEntry.id);
    const pushB = await devB.syncWithAuth({ mode: 'push' });
    assert.equal(pushB.ok, true);
    assert.equal(pushB.direction, 'merged-push');

    // Device A pulls converged state
    await devA.syncWithAuth({ mode: 'sync' });
    const entriesA = devA.getLiveEntries().entries;
    const entriesB = devB.getLiveEntries().entries;
    assert.equal(entriesA.length, 2); // CorpVPN + Cloudflare (GitHub deleted via tombstone!)
    assert.equal(entriesB.length, 2);
    assert.equal(entriesA.find((e) => e.issuer === 'GitHub'), undefined);
    assert.equal(entriesA.find((e) => e.issuer === 'CorpVPN')?.counter, 4);
    assert.equal(entriesB.find((e) => e.issuer === 'CorpVPN')?.counter, 4);
    assert.equal(entriesB.find((e) => e.issuer === 'CorpVPN')?.recoverySummary.remaining, 1);
    assert.ok(entriesB.some((e) => e.issuer === 'Cloudflare'));
  } finally {
    devA.dispose();
    devB.dispose();
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  }
});

test('double-encrypted optional secondary passphrase hides 2FA plaintext even from wgq-auth and restores cleanly on a new device', async () => {
  const dirA = makeTempDir('wgq-2fa-dblA-');
  const dirB = makeTempDir('wgq-2fa-dblB-');
  const remoteShards = new Map();
  const mockAuth = makeMockWgqAuthChannel(remoteShards);
  const SEC_PASS = 'UltraStrong2faPass#2026';

  const devA = new TotpVaultSessionManager({ dataDir: dirA, kdfParams: FAST_KDF, authService: mockAuth });
  const handlerA = create2faApiHandler({}, devA);

  try {
    // Device A creates entry & enables optional secondary passphrase double encryption via HTTP API
    await invoke(handlerA, 'POST', '/entries', {
      issuer: 'AWS',
      account: 'root@prod',
      secret: SECRET_A,
      recoveryCodes: 'AWS-REC-9999',
    });
    await devA.flushPendingSync();

    const enableRes = await invoke(handlerA, 'POST', '/cloud/secondary-passphrase', {
      mode: 'double-encrypted',
      newPassphrase: SEC_PASS,
      rememberLocally: true,
    });
    assert.equal(enableRes.status, 200);
    assert.equal(enableRes.json.cloudSync.encryptionMode, 'double-encrypted');
    assert.ok(!enableRes.raw.includes(SEC_PASS));

    // Inspect raw shard handed to wgq-auth: MUST NOT contain any plaintext 2FA secret or account!
    const storedShard = remoteShards.get('dsh-2fa.enc.json');
    assert.ok(storedShard);
    assert.equal(storedShard.data.encryptionMode, 'double-encrypted');
    assert.equal('vault' in storedShard.data, false);
    const shardJson = JSON.stringify(storedShard.data);
    assert.ok(!shardJson.includes(SECRET_A));
    assert.ok(!shardJson.includes('AWS-REC-9999'));
    assert.ok(!shardJson.includes('root@prod'));

    // Brand-new Device B opens & runs pull-if-newer -> requests secondary passphrase without overwriting remote
    const devB = new TotpVaultSessionManager({ dataDir: dirB, kdfParams: FAST_KDF, authService: mockAuth });
    const handlerB = create2faApiHandler({}, devB);
    try {
      // Fresh empty device must be blocked from clobbering an existing remote shard when setting secondary passphrase
      await devB.ensureReady();
      await assert.rejects(
        () => devB.configureCloudSecondaryPassphrase({ mode: 'double-encrypted', newPassphrase: 'OverwriteAttempt#1' }),
        (err) => err.code === 'TFA_CLOUD_REMOTE_NOT_EMPTY',
      );

      const pullRes = await invoke(handlerB, 'POST', '/cloud/sync', { mode: 'pull-if-newer' });
      assert.equal(pullRes.status, 200);
      assert.equal(pullRes.json.syncResult.needsSecondaryPassphrase, true);
      assert.equal(pullRes.json.cloudSync.needsSecondaryPassphrase, true);
      assert.equal(pullRes.json.entries.length, 0);

      // Wrong secondary passphrase fails with 401
      const wrongRes = await invoke(handlerB, 'POST', '/cloud/unlock-remote', {
        passphrase: 'WrongSecondaryPass#1',
        rememberLocally: true,
      });
      assert.equal(wrongRes.status, 401);
      assert.equal(wrongRes.json.code, 'TFA_INVALID_SECONDARY_PASSPHRASE');

      // Correct secondary passphrase unlocks, decrypts, restores entries, and seals passphrase locally
      const unlockRes = await invoke(handlerB, 'POST', '/cloud/unlock-remote', {
        passphrase: SEC_PASS,
        rememberLocally: true,
      });
      assert.equal(unlockRes.status, 200);
      assert.equal(unlockRes.json.entries.length, 1);
      assert.equal(unlockRes.json.entries[0].issuer, 'AWS');
      assert.equal(unlockRes.json.cloudSync.needsSecondaryPassphrase, false);
      assert.equal(unlockRes.json.cloudSync.hasSavedSecondaryPassphrase, true);
      assert.ok(!unlockRes.raw.includes(SEC_PASS));
      assert.ok(!unlockRes.raw.includes(SECRET_A));
    } finally {
      devB.dispose();
    }

    // Restarted Device B automatically unseals remembered secondary passphrase & stays synced
    const devB2 = new TotpVaultSessionManager({ dataDir: dirB, kdfParams: FAST_KDF, authService: mockAuth });
    try {
      await devB2.ensureReady();
      assert.equal(devB2.getCloudSyncSummary().hasSecondaryPassphraseInMemory, true);
      const syncB2 = await devB2.syncWithAuth({ mode: 'sync' });
      assert.equal(syncB2.ok, true);

      // Forget remembered secondary passphrase clears local file & memory
      const forgot = devB2.forgetSavedSecondaryPassphrase();
      assert.equal(forgot.hasSavedSecondaryPassphrase, false);
      assert.equal(forgot.hasSecondaryPassphraseInMemory, false);
      assert.equal(forgot.needsSecondaryPassphrase, true);

      // Switch back to auth-shared with valid currentPassphrase preserves all entries
      const downgraded = await devB2.configureCloudSecondaryPassphrase({
        mode: 'auth-shared',
        currentPassphrase: SEC_PASS,
      });
      assert.equal(downgraded.cloudSync.encryptionMode, 'auth-shared');
      assert.equal(devB2.getLiveEntries().entries.length, 1);
      assert.equal(remoteShards.get('dsh-2fa.enc.json').data.encryptionMode, 'auth-shared');
    } finally {
      devB2.dispose();
    }
  } finally {
    devA.dispose();
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  }
});
