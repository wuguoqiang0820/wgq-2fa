import crypto from 'node:crypto';
import { appendAuditEntry } from './audit-log.js';
import { isShardChannelCompatible, resolveWgqAuthHandle } from './auth-bridge.js';
import {
  BACKUP_FORMAT,
  DEFAULT_KDF_PARAMS,
  HKDF_VAULT_INFO,
  VAULT_FORMAT,
  create2faError,
  decryptCloudInnerEnvelope,
  decryptEnvelope,
  decryptPortableBackup,
  deriveKeyFromPassphrase,
  encryptCloudInnerEnvelope,
  encryptEnvelope,
  encryptPortableBackup,
  sealCloudSecondaryPassphrase,
  unsealCloudSecondaryPassphrase,
  validatePassphrase,
  zeroBuffer,
} from './crypto.js';
import {
  buildOtpAuthUri,
  generateCodeForEntry,
  parseBatchImportText,
  parseOtpAuthUri,
  verifyEntryCode,
} from './otp.js';
import { resolveDataDir, resolveVaultPath } from './paths.js';
import {
  DEFAULT_GROUPS,
  defaultVaultData,
  deleteSealedCloudSecretFile,
  entryDedupKey,
  merge2faVaultData,
  normalizeDeletedIds,
  normalizeEntryInput,
  readCloudSyncConfigFile,
  readPolicyFile,
  readSealedCloudSecretFile,
  readVaultEnvelopeFile,
  resolveSealRootKey,
  toEntrySummary,
  writeCloudSyncConfigFile,
  writePolicyFile,
  writeSealedCloudSecretFile,
  writeVaultEnvelopeFile,
} from './vault-store.js';

export const CLOUD_SHARD_NAMESPACE = '2fa';
export const CLOUD_SHARD_FORMAT = 'wgq-dsh-2fa-cloud-shard';

export class TotpVaultSessionManager {
  constructor(options = {}) {
    this.ctx = options.ctx || null;
    this.authService = options.authService || null;
    this.storeOpts = {
      dataDir: options.dataDir,
      env: options.env,
      homeDir: options.homeDir,
    };
    this.kdfParams = options.kdfParams || DEFAULT_KDF_PARAMS;
    this.onStateChange = typeof options.onStateChange === 'function' ? options.onStateChange : null;
    this.onInventoryChange = typeof options.onInventoryChange === 'function' ? options.onInventoryChange : null;

    this._keyBuf = null;
    this._keySaltBuf = null;
    this._protectionMode = 'local-seal'; // 'local-seal' | 'passphrase'
    this._vaultData = null;
    this._unlocked = false;
    this._manuallyLocked = false;
    this._expiresAt = null;
    this._lockTimer = null;
    this._policy = readPolicyFile(this.storeOpts);
    this._cloudSecondaryPassphrase = '';
    this._syncQueue = Promise.resolve();
  }

  _emitState() {
    if (this.onStateChange) {
      try {
        this.onStateChange(this.getStatus());
      } catch {
        // isolate listeners
      }
    }
  }

  _emitInventory(detail) {
    if (this.onInventoryChange) {
      try {
        this.onInventoryChange(detail);
      } catch {
        // isolate listeners
      }
    }
  }

  _clearLockTimer() {
    if (this._lockTimer) {
      clearTimeout(this._lockTimer);
      this._lockTimer = null;
    }
    this._expiresAt = null;
  }

  _refreshLockTimer() {
    this._clearLockTimer();
    if (!this._unlocked) return;
    const mins = Number(this._policy.autoLockMinutes || 0);
    if (mins <= 0) return;
    const ms = mins * 60 * 1000;
    this._expiresAt = Date.now() + ms;
    this._lockTimer = setTimeout(() => {
      this.lock('idle-timeout');
    }, ms);
    if (typeof this._lockTimer.unref === 'function') {
      this._lockTimer.unref();
    }
  }

  _detectProtectionModeFromDisk() {
    const envelope = readVaultEnvelopeFile(this.storeOpts);
    if (!envelope) return 'local-seal';
    return envelope.keyMode === 'passphrase' ? 'passphrase' : 'local-seal';
  }

  async ensureReady() {
    if (this._unlocked && this._vaultData) {
      this._refreshLockTimer();
      return this.getStatus();
    }
    if (this._manuallyLocked) {
      return this.getStatus();
    }

    const envelope = readVaultEnvelopeFile(this.storeOpts);
    if (!envelope) {
      // First boot: initialize empty local-sealed vault automatically (zero login wall)
      const sealKey = await resolveSealRootKey(this.ctx, this.storeOpts);
      const initialData = defaultVaultData();
      const saltBuf = crypto.randomBytes(32);
      const encrypted = encryptEnvelope(initialData, sealKey, {
        format: VAULT_FORMAT,
        info: HKDF_VAULT_INFO,
        keyMode: 'local-seal',
        saltBuf,
      });
      writeVaultEnvelopeFile(encrypted, this.storeOpts);
      this._keyBuf = sealKey;
      this._keySaltBuf = saltBuf;
      this._protectionMode = 'local-seal';
      this._vaultData = initialData;
      this._unlocked = true;
      await this._loadSavedCloudSecondaryPassphrase();
      this._refreshLockTimer();
      this._emitState();
      return this.getStatus();
    }

    const mode = envelope.keyMode === 'passphrase' ? 'passphrase' : 'local-seal';
    this._protectionMode = mode;

    if (mode === 'passphrase') {
      // Passphrase-protected vault stays locked until explicitly unlocked
      this._unlocked = false;
      return this.getStatus();
    }

    const sealKey = await resolveSealRootKey(this.ctx, this.storeOpts);
    try {
      const data = decryptEnvelope(envelope, sealKey, {
        expectedFormat: VAULT_FORMAT,
        expectedInfo: HKDF_VAULT_INFO,
      });
      this._keyBuf = sealKey;
      this._keySaltBuf = Buffer.from(String(envelope.salt || ''), 'base64');
      this._vaultData = this._normalizeLoadedVault(data);
      this._unlocked = true;
      await this._loadSavedCloudSecondaryPassphrase();
      this._refreshLockTimer();
      this._emitState();
      return this.getStatus();
    } catch (err) {
      zeroBuffer(sealKey);
      throw err;
    }
  }

  _normalizeLoadedVault(raw) {
    const entries = Array.isArray(raw?.entries) ? raw.entries : [];
    const normalized = [];
    for (const item of entries) {
      try {
        normalized.push(normalizeEntryInput(item, item, { preserveUpdatedAt: true }));
      } catch {
        // skip corrupted single item rather than bricking entire vault
      }
    }
    return {
      schemaVersion: Number(raw?.schemaVersion) || 1,
      revision: Number(raw?.revision) || 0,
      updatedAt: String(raw?.updatedAt || new Date().toISOString()),
      entries: normalized,
      deletedIds: normalizeDeletedIds(raw?.deletedIds || {}),
    };
  }

  async _loadSavedCloudSecondaryPassphrase() {
    if (this._cloudSecondaryPassphrase) return;
    const sealed = readSealedCloudSecretFile(this.storeOpts);
    if (!sealed) return;
    let sealKey = null;
    try {
      sealKey = await resolveSealRootKey(this.ctx, this.storeOpts);
      const pass = unsealCloudSecondaryPassphrase(sealed, sealKey);
      if (pass) {
        this._cloudSecondaryPassphrase = pass;
      }
    } catch {
      // ignore unseal failure; user can re-enter secondary passphrase
    } finally {
      zeroBuffer(sealKey);
    }
  }

  async unlock({ passphrase = '' } = {}) {
    const envelope = readVaultEnvelopeFile(this.storeOpts);
    if (!envelope) {
      this._manuallyLocked = false;
      return this.ensureReady();
    }

    const mode = envelope.keyMode === 'passphrase' ? 'passphrase' : 'local-seal';
    this._protectionMode = mode;

    if (mode === 'local-seal') {
      this._manuallyLocked = false;
      const sealKey = await resolveSealRootKey(this.ctx, this.storeOpts);
      try {
        const data = decryptEnvelope(envelope, sealKey, {
          expectedFormat: VAULT_FORMAT,
          expectedInfo: HKDF_VAULT_INFO,
        });
        zeroBuffer(this._keyBuf);
        this._keyBuf = sealKey;
        this._keySaltBuf = Buffer.from(String(envelope.salt || ''), 'base64');
        this._vaultData = this._normalizeLoadedVault(data);
        this._unlocked = true;
        await this._loadSavedCloudSecondaryPassphrase();
        this._refreshLockTimer();
        appendAuditEntry({ action: 'vault.unlock', purpose: 'resume-local-seal', ok: true }, this.storeOpts);
        this._emitState();
        return this.getStatus();
      } catch (err) {
        zeroBuffer(sealKey);
        appendAuditEntry({ action: 'vault.unlock', ok: false, errorCode: err.code || 'TFA_UNLOCK_FAILED' }, this.storeOpts);
        throw err;
      }
    }

    // Passphrase mode
    validatePassphrase(passphrase);
    const saltBuf = Buffer.from(String(envelope.salt || ''), 'base64');
    if (saltBuf.length < 16) {
      throw create2faError('TFA_CORRUPT_VAULT', '凭据库盐值无效', 500);
    }
    const derivedKey = await deriveKeyFromPassphrase(passphrase, saltBuf, envelope.kdf);
    try {
      const data = decryptEnvelope(envelope, derivedKey, {
        expectedFormat: VAULT_FORMAT,
        expectedInfo: HKDF_VAULT_INFO,
      });
      zeroBuffer(this._keyBuf);
      this._keyBuf = derivedKey;
      this._keySaltBuf = saltBuf;
      this._vaultData = this._normalizeLoadedVault(data);
      this._unlocked = true;
      this._manuallyLocked = false;
      await this._loadSavedCloudSecondaryPassphrase();
      this._refreshLockTimer();
      appendAuditEntry({ action: 'vault.unlock', purpose: 'passphrase-unlock', ok: true }, this.storeOpts);
      this._emitState();
      return this.getStatus();
    } catch (err) {
      zeroBuffer(derivedKey);
      appendAuditEntry({ action: 'vault.unlock', ok: false, errorCode: err.code || 'TFA_INVALID_PASSPHRASE' }, this.storeOpts);
      throw err;
    }
  }

  lock(reason = 'manual') {
    this._clearLockTimer();
    zeroBuffer(this._keyBuf);
    this._keyBuf = null;
    this._keySaltBuf = null;
    this._vaultData = null;
    this._cloudSecondaryPassphrase = '';
    this._unlocked = false;
    this._manuallyLocked = true;
    appendAuditEntry({ action: 'vault.lock', purpose: reason, ok: true }, this.storeOpts);
    this._emitState();
    return this.getStatus();
  }

  dispose() {
    this._clearLockTimer();
    zeroBuffer(this._keyBuf);
    this._keyBuf = null;
    this._keySaltBuf = null;
    this._vaultData = null;
    this._cloudSecondaryPassphrase = '';
    this._unlocked = false;
  }

  requireUnlocked() {
    if (!this._unlocked || !this._vaultData || !this._keyBuf) {
      throw create2faError(
        'TFA_LOCKED',
        this._protectionMode === 'passphrase'
          ? '2FA 保险库已锁定，请输入主加密口令解锁'
          : '2FA 保险库已暂停锁定，请先恢复会话',
        423,
      );
    }
    this._refreshLockTimer();
  }

  _persistVault({ bumpRevision = true } = {}) {
    this.requireUnlocked();
    if (bumpRevision) {
      this._vaultData.revision = Number(this._vaultData.revision || 0) + 1;
      this._vaultData.updatedAt = new Date().toISOString();
    }
    this._vaultData.deletedIds = normalizeDeletedIds(this._vaultData.deletedIds || {});
    const isPassphrase = this._protectionMode === 'passphrase';
    const saltBuf = isPassphrase && Buffer.isBuffer(this._keySaltBuf)
      ? this._keySaltBuf
      : crypto.randomBytes(32);
    const envelope = encryptEnvelope(this._vaultData, this._keyBuf, {
      format: VAULT_FORMAT,
      info: HKDF_VAULT_INFO,
      keyMode: this._protectionMode,
      saltBuf,
      kdf: isPassphrase ? this.kdfParams : null,
    });
    writeVaultEnvelopeFile(envelope, this.storeOpts);
    return envelope;
  }

  async configurePassphrase({ currentPassphrase = '', newPassphrase = '', clear = false } = {}) {
    await this.ensureReady();
    this.requireUnlocked();

    // If currently passphrase-protected, verify currentPassphrase first
    if (this._protectionMode === 'passphrase') {
      const envelope = readVaultEnvelopeFile(this.storeOpts);
      if (envelope) {
        validatePassphrase(currentPassphrase);
        const saltBuf = Buffer.from(String(envelope.salt || ''), 'base64');
        const checkKey = await deriveKeyFromPassphrase(currentPassphrase, saltBuf, envelope.kdf);
        try {
          decryptEnvelope(envelope, checkKey, {
            expectedFormat: VAULT_FORMAT,
            expectedInfo: HKDF_VAULT_INFO,
          });
        } finally {
          zeroBuffer(checkKey);
        }
      }
    }

    if (clear) {
      const sealKey = await resolveSealRootKey(this.ctx, this.storeOpts);
      zeroBuffer(this._keyBuf);
      this._keyBuf = sealKey;
      this._keySaltBuf = crypto.randomBytes(32);
      this._protectionMode = 'local-seal';
      this._persistVault();
      appendAuditEntry({ action: 'vault.passphrase.clear', ok: true }, this.storeOpts);
      this._emitState();
      return this.getStatus();
    }

    validatePassphrase(newPassphrase);
    const newSalt = crypto.randomBytes(32);
    const newKey = await deriveKeyFromPassphrase(newPassphrase, newSalt, this.kdfParams);
    zeroBuffer(this._keyBuf);
    this._keyBuf = newKey;
    this._keySaltBuf = newSalt;
    this._protectionMode = 'passphrase';
    this._persistVault();
    appendAuditEntry({ action: 'vault.passphrase.set', ok: true }, this.storeOpts);
    this._emitState();
    return this.getStatus();
  }

  getPolicy() {
    return { ...this._policy };
  }

  updatePolicy(patch = {}) {
    const merged = {
      ...this._policy,
      ...patch,
    };
    this._policy = writePolicyFile(merged, this.storeOpts);
    this._refreshLockTimer();
    appendAuditEntry({ action: 'policy.update', ok: true }, this.storeOpts);
    this._emitState();
    return this.getPolicy();
  }

  getStatus() {
    const mode = this._unlocked ? this._protectionMode : this._detectProtectionModeFromDisk();
    const entries = this._unlocked && this._vaultData ? this._vaultData.entries : [];
    const favorites = entries.filter((e) => e.favorite).length;
    const withRecovery = entries.filter((e) => (e.recoveryCodes || []).some((r) => !r.used)).length;
    const dataDir = resolveDataDir(this.storeOpts.dataDir, this.storeOpts.env, this.storeOpts.homeDir);

    return {
      state: this._unlocked ? 'unlocked' : 'locked',
      unlocked: this._unlocked,
      protectionMode: mode,
      expiresAt: this._expiresAt,
      revision: this._vaultData?.revision ?? 0,
      updatedAt: this._vaultData?.updatedAt ?? null,
      vaultPath: resolveVaultPath(dataDir),
      policy: this.getPolicy(),
      counts: {
        total: entries.length,
        favorites,
        withRecovery,
        totp: entries.filter((e) => e.type === 'totp').length,
        hotp: entries.filter((e) => e.type === 'hotp').length,
        steam: entries.filter((e) => e.type === 'steam').length,
      },
    };
  }

  getVaultDataSnapshot() {
    this.requireUnlocked();
    return {
      ...this._vaultData,
      entries: this._vaultData.entries.map((e) => ({
        ...e,
        tags: [...(e.tags || [])],
        allowedConsumers: [...(e.allowedConsumers || [])],
        recoveryCodes: (e.recoveryCodes || []).map((r) => ({ ...r })),
      })),
    };
  }

  getLiveEntries(timeMs = Date.now()) {
    this.requireUnlocked();
    const sorted = [...this._vaultData.entries].sort((a, b) => {
      if (Boolean(a.favorite) !== Boolean(b.favorite)) return a.favorite ? -1 : 1;
      const cmpIssuer = a.issuer.localeCompare(b.issuer, 'zh-CN');
      if (cmpIssuer !== 0) return cmpIssuer;
      return a.account.localeCompare(b.account, 'zh-CN');
    });

    const groupsMap = new Map();
    for (const g of DEFAULT_GROUPS) groupsMap.set(g, 0);

    const items = sorted.map((entry) => {
      const g = entry.group || '其他';
      groupsMap.set(g, (groupsMap.get(g) || 0) + 1);
      return {
        ...toEntrySummary(entry),
        otp: generateCodeForEntry(entry, timeMs),
      };
    });

    const groups = [...groupsMap.entries()].map(([name, count]) => ({ name, count }));
    return {
      serverTimeMs: timeMs,
      entries: items,
      groups,
    };
  }

  addEntry(input = {}) {
    this.requireUnlocked();
    let baseInput = { ...input };
    if (typeof input.uri === 'string' && input.uri.trim()) {
      const parsed = parseOtpAuthUri(input.uri.trim());
      baseInput = {
        ...parsed,
        ...input,
        secret: input.secret || parsed.secret,
        issuer: input.issuer || parsed.issuer,
        account: input.account || parsed.account,
        type: input.type || parsed.type,
        algorithm: input.algorithm || parsed.algorithm,
        digits: input.digits ?? parsed.digits,
        period: input.period ?? parsed.period,
        counter: input.counter ?? parsed.counter,
      };
    }

    const entry = normalizeEntryInput(baseInput, null);
    if (this._vaultData.deletedIds) {
      delete this._vaultData.deletedIds[entry.id];
    }
    this._vaultData.entries.push(entry);
    this._persistVault();
    appendAuditEntry({
      action: 'entry.create',
      entryId: entry.id,
      entryLabel: `${entry.issuer} (${entry.account})`,
      ok: true,
    }, this.storeOpts);
    this._emitInventory({ action: 'create', id: entry.id });
    this._scheduleAutoSyncAfterWrite();
    return {
      ...toEntrySummary(entry),
      otp: generateCodeForEntry(entry),
    };
  }

  updateEntry(id, patch = {}) {
    this.requireUnlocked();
    const idx = this._vaultData.entries.findIndex((e) => e.id === id);
    if (idx < 0) {
      throw create2faError('TFA_NOT_FOUND', `未找到 2FA 令牌: ${id}`, 404);
    }
    const existing = this._vaultData.entries[idx];
    const updated = normalizeEntryInput(patch, existing);
    this._vaultData.entries[idx] = updated;
    this._persistVault();
    appendAuditEntry({
      action: 'entry.update',
      entryId: updated.id,
      entryLabel: `${updated.issuer} (${updated.account})`,
      ok: true,
    }, this.storeOpts);
    this._emitInventory({ action: 'update', id: updated.id });
    this._scheduleAutoSyncAfterWrite();
    return {
      ...toEntrySummary(updated),
      otp: generateCodeForEntry(updated),
    };
  }

  deleteEntry(id) {
    this.requireUnlocked();
    const idx = this._vaultData.entries.findIndex((e) => e.id === id);
    if (idx < 0) {
      throw create2faError('TFA_NOT_FOUND', `未找到 2FA 令牌: ${id}`, 404);
    }
    const [removed] = this._vaultData.entries.splice(idx, 1);
    this._vaultData.deletedIds = normalizeDeletedIds({
      ...(this._vaultData.deletedIds || {}),
      [removed.id]: new Date().toISOString(),
    });
    this._persistVault();
    appendAuditEntry({
      action: 'entry.delete',
      entryId: removed.id,
      entryLabel: `${removed.issuer} (${removed.account})`,
      ok: true,
    }, this.storeOpts);
    this._emitInventory({ action: 'delete', id: removed.id });
    this._scheduleAutoSyncAfterWrite();
    return { id: removed.id };
  }

  toggleFavorite(id) {
    this.requireUnlocked();
    const entry = this._vaultData.entries.find((e) => e.id === id);
    if (!entry) {
      throw create2faError('TFA_NOT_FOUND', `未找到 2FA 令牌: ${id}`, 404);
    }
    entry.favorite = !entry.favorite;
    entry.updatedAt = new Date().toISOString();
    this._persistVault();
    this._emitInventory({ action: 'favorite', id: entry.id });
    this._scheduleAutoSyncAfterWrite();
    return {
      ...toEntrySummary(entry),
      otp: generateCodeForEntry(entry),
    };
  }

  advanceHotp(id) {
    this.requireUnlocked();
    const entry = this._vaultData.entries.find((e) => e.id === id);
    if (!entry) {
      throw create2faError('TFA_NOT_FOUND', `未找到 2FA 令牌: ${id}`, 404);
    }
    if (entry.type !== 'hotp') {
      throw create2faError('TFA_NOT_HOTP', '仅 HOTP 计数型令牌支持递增计数器');
    }
    entry.counter = Number(entry.counter || 0) + 1;
    entry.lastUsedAt = new Date().toISOString();
    entry.useCount = Number(entry.useCount || 0) + 1;
    entry.updatedAt = entry.lastUsedAt;
    this._persistVault();
    appendAuditEntry({
      action: 'entry.hotp-next',
      entryId: entry.id,
      entryLabel: `${entry.issuer} (${entry.account})`,
      ok: true,
    }, this.storeOpts);
    this._scheduleAutoSyncAfterWrite();
    return {
      ...toEntrySummary(entry),
      otp: generateCodeForEntry(entry),
    };
  }

  recordEntryUse(id) {
    if (!this._unlocked || !this._vaultData) return;
    const entry = this._vaultData.entries.find((e) => e.id === id);
    if (!entry) return;
    entry.lastUsedAt = new Date().toISOString();
    entry.useCount = Number(entry.useCount || 0) + 1;
    this._persistVault({ bumpRevision: false });
  }

  toggleRecoveryCode(entryId, codeId) {
    this.requireUnlocked();
    const entry = this._vaultData.entries.find((e) => e.id === entryId);
    if (!entry) {
      throw create2faError('TFA_NOT_FOUND', `未找到 2FA 令牌: ${entryId}`, 404);
    }
    const target = (entry.recoveryCodes || []).find((c) => c.id === codeId);
    if (!target) {
      throw create2faError('TFA_NOT_FOUND', '未找到指定恢复码', 404);
    }
    target.used = !target.used;
    target.usedAt = target.used ? new Date().toISOString() : null;
    entry.updatedAt = new Date().toISOString();
    this._persistVault();
    appendAuditEntry({
      action: 'entry.recovery-toggle',
      entryId: entry.id,
      entryLabel: `${entry.issuer} (${entry.account})`,
      ok: true,
    }, this.storeOpts);
    this._scheduleAutoSyncAfterWrite();
    return {
      entry: toEntrySummary(entry),
      recoveryCodes: entry.recoveryCodes.map((r) => ({ ...r })),
    };
  }

  verifyCodeForEntry(id, token, { timeMs = Date.now(), window = 1 } = {}) {
    this.requireUnlocked();
    const entry = this._vaultData.entries.find((e) => e.id === id);
    if (!entry) {
      throw create2faError('TFA_NOT_FOUND', `未找到 2FA 令牌: ${id}`, 404);
    }
    const res = verifyEntryCode(entry, token, { timeMs, window });
    appendAuditEntry({
      action: 'entry.verify',
      entryId: entry.id,
      entryLabel: `${entry.issuer} (${entry.account})`,
      ok: res.valid,
      errorCode: res.valid ? '' : 'TFA_CODE_MISMATCH',
    }, this.storeOpts);
    return res;
  }

  /**
   * Explicitly audited reveal of migration URI & recovery codes for a single entry.
   */
  revealEntry(id, { reason = 'ui-reveal' } = {}) {
    this.requireUnlocked();
    const entry = this._vaultData.entries.find((e) => e.id === id);
    if (!entry) {
      throw create2faError('TFA_NOT_FOUND', `未找到 2FA 令牌: ${id}`, 404);
    }
    appendAuditEntry({
      action: 'entry.reveal',
      purpose: reason,
      entryId: entry.id,
      entryLabel: `${entry.issuer} (${entry.account})`,
      ok: true,
    }, this.storeOpts);
    return {
      id: entry.id,
      issuer: entry.issuer,
      account: entry.account,
      otpauthUri: buildOtpAuthUri(entry),
      secret: entry.secret,
      recoveryCodes: (entry.recoveryCodes || []).map((r) => ({ ...r })),
    };
  }

  previewBatchImport(rawText) {
    this.requireUnlocked();
    const parsed = parseBatchImportText(rawText);
    const existingKeys = new Set(this._vaultData.entries.map(entryDedupKey));
    const batchSeen = new Set();

    const items = parsed.entries.map((item, idx) => {
      const fp = entryDedupKey(item);
      const duplicateInVault = existingKeys.has(fp);
      const duplicateInBatch = batchSeen.has(fp);
      batchSeen.add(fp);
      return {
        index: idx,
        issuer: item.issuer,
        account: item.account,
        type: item.type,
        algorithm: item.algorithm,
        digits: item.digits,
        period: item.period,
        counter: item.counter,
        source: item.source,
        fingerprint: fp,
        duplicate: duplicateInVault || duplicateInBatch,
        duplicateInVault,
        duplicateInBatch,
      };
    });

    return {
      items,
      errors: parsed.errors,
      summary: {
        totalParsed: items.length,
        newCount: items.filter((x) => !x.duplicate).length,
        duplicateCount: items.filter((x) => x.duplicate).length,
        errorCount: parsed.errors.length,
      },
    };
  }

  commitBatchImport(rawText, { group = '其他', skipDuplicates = true } = {}) {
    this.requireUnlocked();
    const parsed = parseBatchImportText(rawText);
    const existingByFp = new Map();
    for (const e of this._vaultData.entries) {
      existingByFp.set(entryDedupKey(e), e);
    }

    let added = 0;
    let skipped = 0;
    let updated = 0;
    const batchSeen = new Set();

    for (const item of parsed.entries) {
      const fp = entryDedupKey(item);
      if (batchSeen.has(fp)) {
        skipped += 1;
        continue;
      }
      batchSeen.add(fp);

      const existing = existingByFp.get(fp);
      if (existing) {
        if (skipDuplicates) {
          skipped += 1;
          continue;
        }
        const idx = this._vaultData.entries.findIndex((e) => e.id === existing.id);
        const merged = normalizeEntryInput(
          { ...item, group: existing.group || group },
          existing,
        );
        this._vaultData.entries[idx] = merged;
        updated += 1;
      } else {
        const created = normalizeEntryInput({ ...item, group }, null);
        this._vaultData.entries.push(created);
        existingByFp.set(fp, created);
        added += 1;
      }
    }

    if (added > 0 || updated > 0) {
      this._persistVault();
      this._emitInventory({ action: 'import', added, updated });
      this._scheduleAutoSyncAfterWrite();
    }

    appendAuditEntry({
      action: 'import.batch',
      purpose: `added=${added},updated=${updated},skipped=${skipped}`,
      ok: true,
    }, this.storeOpts);

    return {
      added,
      updated,
      skipped,
      errors: parsed.errors,
    };
  }

  async exportEncryptedBackup({ passphrase }) {
    this.requireUnlocked();
    validatePassphrase(passphrase);
    const payload = {
      schemaVersion: 1,
      exportedAt: new Date().toISOString(),
      entries: this._vaultData.entries.map((e) => ({
        issuer: e.issuer,
        account: e.account,
        type: e.type,
        secret: e.secret,
        algorithm: e.algorithm,
        digits: e.digits,
        period: e.period,
        counter: e.counter,
        group: e.group,
        tags: [...(e.tags || [])],
        favorite: Boolean(e.favorite),
        note: e.note || '',
        allowedConsumers: [...(e.allowedConsumers || [])],
        recoveryCodes: (e.recoveryCodes || []).map((r) => ({ ...r })),
      })),
    };
    const envelope = await encryptPortableBackup(payload, passphrase, this.kdfParams);
    appendAuditEntry({
      action: 'backup.export',
      purpose: `count=${payload.entries.length}`,
      ok: true,
    }, this.storeOpts);
    return {
      filename: `wgq-2fa-backup-${new Date().toISOString().slice(0, 10)}.enc.json`,
      count: payload.entries.length,
      envelope,
    };
  }

  async importEncryptedBackup({ backup, passphrase, skipDuplicates = true }) {
    this.requireUnlocked();
    let parsedEnvelope;
    try {
      parsedEnvelope = typeof backup === 'string' ? JSON.parse(backup) : backup;
    } catch {
      throw create2faError('TFA_INVALID_BACKUP', '备份文件不是有效的 JSON 格式', 400);
    }
    if (!parsedEnvelope || parsedEnvelope.format !== BACKUP_FORMAT) {
      throw create2faError('TFA_INVALID_BACKUP', '备份文件内容不是有效的 wgq-dsh-2fa-backup 格式', 400);
    }
    const payload = await decryptPortableBackup(parsedEnvelope, passphrase);
    const incoming = Array.isArray(payload?.entries) ? payload.entries : [];

    const existingByFp = new Map();
    for (const e of this._vaultData.entries) {
      existingByFp.set(entryDedupKey(e), e);
    }

    let added = 0;
    let updated = 0;
    let skipped = 0;

    for (const rawItem of incoming) {
      const normalized = normalizeEntryInput(rawItem, null);
      const fp = entryDedupKey(normalized);
      const existing = existingByFp.get(fp);
      if (existing) {
        if (skipDuplicates) {
          skipped += 1;
          continue;
        }
        const idx = this._vaultData.entries.findIndex((e) => e.id === existing.id);
        this._vaultData.entries[idx] = normalizeEntryInput(rawItem, existing);
        updated += 1;
      } else {
        this._vaultData.entries.push(normalized);
        existingByFp.set(fp, normalized);
        added += 1;
      }
    }

    if (added > 0 || updated > 0) {
      this._persistVault();
      this._emitInventory({ action: 'backup-import', added, updated });
      this._scheduleAutoSyncAfterWrite();
    }

    appendAuditEntry({
      action: 'backup.import',
      purpose: `added=${added},updated=${updated},skipped=${skipped}`,
      ok: true,
    }, this.storeOpts);

    return { added, updated, skipped, totalInBackup: incoming.length };
  }

  // --- wgq-auth Independent Encrypted Shard Sync (`dsh-2fa.enc.json`) + Optional Secondary Passphrase ---

  _resolveAuthChannel() {
    const handle = resolveWgqAuthHandle(this.ctx, this.authService);
    if (!handle) {
      return {
        handle: null,
        available: false,
        compatible: false,
        ready: false,
        unlocked: false,
        configured: false,
        repoPrivateVerified: false,
        repoUrl: '',
        branch: '',
        githubLogin: '',
        shardFile: 'dsh-2fa.enc.json',
      };
    }
    const compatible = isShardChannelCompatible(handle);
    if (!compatible) {
      const st = typeof handle.getStatus === 'function' ? handle.getStatus() : {};
      return {
        handle,
        available: true,
        compatible: false,
        ready: false,
        unlocked: Boolean(st?.unlocked),
        configured: Boolean(st?.githubSync?.configured),
        repoPrivateVerified: Boolean(st?.githubSync?.repoPrivateVerified),
        repoUrl: st?.githubSync?.repoUrl || '',
        branch: '',
        githubLogin: '',
        shardFile: 'dsh-2fa.enc.json',
      };
    }
    const ch = handle.getShardChannelStatus();
    const baseDir = String(ch.baseFilePath || 'vault.enc.json').replace(/^\/+/, '');
    const slash = baseDir.lastIndexOf('/');
    const shardFile = slash >= 0 ? `${baseDir.slice(0, slash + 1)}dsh-${CLOUD_SHARD_NAMESPACE}.enc.json` : `dsh-${CLOUD_SHARD_NAMESPACE}.enc.json`;
    return {
      handle,
      available: true,
      compatible: true,
      ready: Boolean(ch.ready),
      unlocked: Boolean(ch.unlocked),
      configured: Boolean(ch.configured),
      repoPrivateVerified: Boolean(ch.repoPrivateVerified),
      repoUrl: ch.repoUrl || '',
      branch: ch.branch || '',
      githubLogin: ch.githubLogin || '',
      shardFile,
    };
  }

  getCloudSyncSummary() {
    const cfg = readCloudSyncConfigFile(this.storeOpts);
    const ch = this._resolveAuthChannel();
    const hasSavedSecondaryPassphrase = Boolean(readSealedCloudSecretFile(this.storeOpts));
    const hasSecondaryPassphraseInMemory = Boolean(this._cloudSecondaryPassphrase);
    return {
      ...cfg,
      shardNamespace: CLOUD_SHARD_NAMESPACE,
      shardFile: ch.shardFile,
      hasSavedSecondaryPassphrase,
      hasSecondaryPassphraseInMemory,
      localRevision: this._vaultData ? Number(this._vaultData.revision || 0) : 0,
      authChannel: {
        available: ch.available,
        compatible: ch.compatible,
        ready: ch.ready,
        unlocked: ch.unlocked,
        configured: ch.configured,
        repoPrivateVerified: ch.repoPrivateVerified,
        repoUrl: ch.repoUrl,
        branch: ch.branch,
        githubLogin: ch.githubLogin,
      },
    };
  }

  updateCloudSyncConfig(patch = {}) {
    const nextPatch = {};
    if (patch.enabled !== undefined) nextPatch.enabled = Boolean(patch.enabled);
    if (patch.autoSyncOnWrite !== undefined) nextPatch.autoSyncOnWrite = Boolean(patch.autoSyncOnWrite);
    if (patch.autoPullOnOpen !== undefined) nextPatch.autoPullOnOpen = Boolean(patch.autoPullOnOpen);
    writeCloudSyncConfigFile(nextPatch, this.storeOpts);
    appendAuditEntry({ action: 'cloud.config.update', ok: true }, this.storeOpts);
    this._emitState();
    return this.getCloudSyncSummary();
  }

  _enqueueSync(taskFn) {
    const next = this._syncQueue.then(taskFn, taskFn);
    this._syncQueue = next.catch(() => {});
    return next;
  }

  async flushPendingSync() {
    await this._syncQueue;
  }

  _scheduleAutoSyncAfterWrite() {
    const cfg = readCloudSyncConfigFile(this.storeOpts);
    if (!cfg.enabled || !cfg.autoSyncOnWrite || cfg.needsSecondaryPassphrase) return;
    const ch = this._resolveAuthChannel();
    if (!ch.ready) return;
    if (cfg.encryptionMode === 'double-encrypted' && !this._cloudSecondaryPassphrase) return;
    void this.syncWithAuth({ mode: 'sync' }).catch(() => {});
  }

  async _buildCloudShardPayload(encryptionMode, passphraseOverride = '') {
    const snapshot = this.getVaultDataSnapshot();
    const vaultPayload = {
      schemaVersion: snapshot.schemaVersion || 1,
      revision: Number(snapshot.revision || 0),
      updatedAt: snapshot.updatedAt || new Date().toISOString(),
      entries: snapshot.entries,
      deletedIds: normalizeDeletedIds(snapshot.deletedIds || {}),
    };

    if (encryptionMode === 'double-encrypted') {
      const pass = passphraseOverride || this._cloudSecondaryPassphrase;
      if (!pass) {
        throw create2faError(
          'TFA_SECONDARY_PASSPHRASE_REQUIRED',
          '当前已启用 2FA 独立二次口令双层加密，请先输入二次口令后再推送同步',
          401,
        );
      }
      const innerEnvelope = await encryptCloudInnerEnvelope(vaultPayload, pass, this.kdfParams);
      return {
        format: CLOUD_SHARD_FORMAT,
        version: 1,
        encryptionMode: 'double-encrypted',
        revision: vaultPayload.revision,
        updatedAt: vaultPayload.updatedAt,
        innerEnvelope,
      };
    }

    return {
      format: CLOUD_SHARD_FORMAT,
      version: 1,
      encryptionMode: 'auth-shared',
      revision: vaultPayload.revision,
      updatedAt: vaultPayload.updatedAt,
      vault: vaultPayload,
    };
  }

  async _unpackCloudShardPayload(remoteData, passphraseOverride = '') {
    if (!remoteData || typeof remoteData !== 'object' || remoteData.format !== CLOUD_SHARD_FORMAT) {
      throw create2faError('TFA_CORRUPT_CLOUD_SHARD', '远端 dsh-2fa.enc.json 分片格式不受支持', 500);
    }

    if (remoteData.encryptionMode === 'double-encrypted') {
      const pass = passphraseOverride || this._cloudSecondaryPassphrase;
      if (!pass) {
        return {
          needsSecondaryPassphrase: true,
          encryptionMode: 'double-encrypted',
          vault: null,
        };
      }
      const vault = await decryptCloudInnerEnvelope(remoteData.innerEnvelope, pass);
      return {
        needsSecondaryPassphrase: false,
        encryptionMode: 'double-encrypted',
        vault: this._normalizeLoadedVault(vault),
      };
    }

    if (!remoteData.vault || typeof remoteData.vault !== 'object') {
      throw create2faError('TFA_CORRUPT_CLOUD_SHARD', '远端 2FA 分片缺少有效数据体', 500);
    }
    return {
      needsSecondaryPassphrase: false,
      encryptionMode: 'auth-shared',
      vault: this._normalizeLoadedVault(remoteData.vault),
    };
  }

  async _rememberSecondaryPassphraseLocally(passphrase, rememberLocally) {
    this._cloudSecondaryPassphrase = passphrase;
    if (rememberLocally) {
      const sealKey = await resolveSealRootKey(this.ctx, this.storeOpts);
      try {
        const sealed = sealCloudSecondaryPassphrase(passphrase, sealKey);
        writeSealedCloudSecretFile(sealed, this.storeOpts);
      } finally {
        zeroBuffer(sealKey);
      }
    } else {
      deleteSealedCloudSecretFile(this.storeOpts);
    }
  }

  forgetSavedSecondaryPassphrase() {
    this._cloudSecondaryPassphrase = '';
    deleteSealedCloudSecretFile(this.storeOpts);
    const cfg = readCloudSyncConfigFile(this.storeOpts);
    if (cfg.encryptionMode === 'double-encrypted') {
      writeCloudSyncConfigFile({ needsSecondaryPassphrase: true }, this.storeOpts);
    }
    appendAuditEntry({ action: 'cloud.passphrase.forget', ok: true }, this.storeOpts);
    this._emitState();
    return this.getCloudSyncSummary();
  }

  _constantTimeEqualStr(a, b) {
    const ba = Buffer.from(String(a || ''), 'utf8');
    const bb = Buffer.from(String(b || ''), 'utf8');
    if (ba.length !== bb.length) return false;
    return crypto.timingSafeEqual(ba, bb);
  }

  _isVaultEmpty() {
    return (
      Boolean(this._vaultData)
      && this._vaultData.entries.length === 0
      && Object.keys(this._vaultData.deletedIds || {}).length === 0
      && Number(this._vaultData.revision || 0) === 0
    );
  }

  async configureCloudSecondaryPassphrase({
    mode = 'double-encrypted',
    currentPassphrase = '',
    newPassphrase = '',
    rememberLocally = true,
  } = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    await this.flushPendingSync();
    const curCfg = readCloudSyncConfigFile(this.storeOpts);
    const ch = this._resolveAuthChannel();

    if (mode === 'auth-shared') {
      if (curCfg.encryptionMode === 'double-encrypted') {
        const effectiveCurrent = currentPassphrase || this._cloudSecondaryPassphrase;
        if (!effectiveCurrent) {
          throw create2faError('TFA_SECONDARY_PASSPHRASE_REQUIRED', '关闭独立二次口令前，请先输入当前 2FA 二次口令校验身份', 401);
        }
        if (this._cloudSecondaryPassphrase && currentPassphrase && !this._constantTimeEqualStr(currentPassphrase, this._cloudSecondaryPassphrase)) {
          throw create2faError('TFA_INVALID_SECONDARY_PASSPHRASE', '当前 2FA 二次口令不正确', 401);
        }
        if (ch.ready && (curCfg.needsSecondaryPassphrase || !this._cloudSecondaryPassphrase || this._isVaultEmpty())) {
          // Pull & merge remote entries first so downgrading never wipes remote data
          const remoteCheck = await ch.handle.pullPluginShard(CLOUD_SHARD_NAMESPACE, { consumer: '@wgq/dsh-2fa', purpose: 'pre-downgrade-check' });
          if (remoteCheck.exists) {
            await this.syncWithAuth({ mode: 'pull', passphraseOverride: effectiveCurrent });
          }
        }
      }
      this._cloudSecondaryPassphrase = '';
      deleteSealedCloudSecretFile(this.storeOpts);
      writeCloudSyncConfigFile({
        encryptionMode: 'auth-shared',
        needsSecondaryPassphrase: false,
        lastSyncError: '',
      }, this.storeOpts);
      appendAuditEntry({ action: 'cloud.mode.auth-shared', ok: true }, this.storeOpts);
      if (ch.ready) {
        const sync = await this.syncWithAuth({ mode: 'force-push', encryptionModeOverride: 'auth-shared' });
        return { cloudSync: this.getCloudSyncSummary(), sync };
      }
      this._emitState();
      return { cloudSync: this.getCloudSyncSummary(), sync: null };
    }

    // Enable or rotate double-encrypted secondary passphrase
    validatePassphrase(newPassphrase);
    if (curCfg.encryptionMode === 'double-encrypted' && curCfg.needsSecondaryPassphrase) {
      if (!currentPassphrase) {
        throw create2faError('TFA_SECONDARY_PASSPHRASE_REQUIRED', '修改独立二次口令前，请先输入当前 2FA 二次口令', 401);
      }
      if (ch.ready) {
        await this.syncWithAuth({ mode: 'pull', passphraseOverride: currentPassphrase });
      }
    } else if (curCfg.encryptionMode === 'double-encrypted' && this._cloudSecondaryPassphrase && currentPassphrase) {
      if (!this._constantTimeEqualStr(currentPassphrase, this._cloudSecondaryPassphrase)) {
        throw create2faError('TFA_INVALID_SECONDARY_PASSPHRASE', '当前 2FA 二次口令不正确', 401);
      }
    } else if (ch.ready && this._isVaultEmpty() && !curCfg.remoteSha) {
      // Guard fresh device against accidentally overwriting an existing remote shard with an empty vault
      const remoteCheck = await ch.handle.pullPluginShard(CLOUD_SHARD_NAMESPACE, { consumer: '@wgq/dsh-2fa', purpose: 'pre-enable-check' });
      if (remoteCheck.exists) {
        throw create2faError(
          'TFA_CLOUD_REMOTE_NOT_EMPTY',
          '检测到云端已存在 2FA 分片，请先拉取并恢复现有令牌后再启用或修改二次口令，以免覆盖云端数据',
          409,
        );
      }
    }

    await this._rememberSecondaryPassphraseLocally(newPassphrase, Boolean(rememberLocally));
    writeCloudSyncConfigFile({
      encryptionMode: 'double-encrypted',
      needsSecondaryPassphrase: false,
      lastSyncError: '',
    }, this.storeOpts);
    appendAuditEntry({ action: 'cloud.mode.double-encrypted', ok: true }, this.storeOpts);

    if (ch.ready) {
      const sync = await this.syncWithAuth({ mode: 'force-push', encryptionModeOverride: 'double-encrypted' });
      return { cloudSync: this.getCloudSyncSummary(), sync };
    }
    this._emitState();
    return { cloudSync: this.getCloudSyncSummary(), sync: null };
  }

  async unlockCloudRemote({ passphrase = '', rememberLocally = true } = {}) {
    await this.ensureReady();
    this.requireUnlocked();
    validatePassphrase(passphrase);
    const result = await this.syncWithAuth({ mode: 'sync', passphraseOverride: passphrase });
    if (result.ok && result.encryptionMode === 'double-encrypted') {
      await this._rememberSecondaryPassphraseLocally(passphrase, Boolean(rememberLocally));
      writeCloudSyncConfigFile({
        encryptionMode: 'double-encrypted',
        needsSecondaryPassphrase: false,
        lastSyncError: '',
      }, this.storeOpts);
    } else if (result.ok) {
      // Remote shard was switched back to auth-shared on another device; do not keep stale secondary lock flag
      this._cloudSecondaryPassphrase = '';
      deleteSealedCloudSecretFile(this.storeOpts);
      writeCloudSyncConfigFile({
        encryptionMode: 'auth-shared',
        needsSecondaryPassphrase: false,
        lastSyncError: '',
      }, this.storeOpts);
    }
    this._emitState();
    return {
      ...result,
      cloudSync: this.getCloudSyncSummary(),
    };
  }

  async syncWithAuth({ mode = 'sync', passphraseOverride = '', encryptionModeOverride = '' } = {}) {
    return this._enqueueSync(async () => {
      await this.ensureReady();
      this.requireUnlocked();

      const ch = this._resolveAuthChannel();
      if (!ch.available) {
        throw create2faError('TFA_AUTH_UNAVAILABLE', '未检测到凭据中心 (@wgq/dsh-auth)，请先安装并启用凭据中心插件', 503);
      }
      if (!ch.compatible) {
        throw create2faError('TFA_AUTH_OUTDATED', '当前凭据中心版本过旧，请升级并重启 @wgq/dsh-auth 以启用插件加密分片同步', 501);
      }
      if (!ch.ready) {
        throw create2faError('TFA_AUTH_NOT_READY', '凭据中心尚未配置 GitHub 私有仓库或当前处于暂停锁定状态，请先在「凭据中心」完成配置', 400);
      }

      const cfg = readCloudSyncConfigFile(this.storeOpts);
      const consumerMeta = { consumer: '@wgq/dsh-2fa', purpose: `2fa.${mode}`, origin: 'ui' };

      const recordFail = (err) => {
        writeCloudSyncConfigFile({
          lastSyncAt: new Date().toISOString(),
          lastSyncOk: false,
          lastSyncError: err?.message || String(err),
        }, this.storeOpts);
      };

      const isLocalEmpty = () => (
        this._vaultData.entries.length === 0
        && Object.keys(this._vaultData.deletedIds || {}).length === 0
        && Number(this._vaultData.revision || 0) === 0
      );

      const pushCurrent = async (encryptionMode, expectedSha, { force = false } = {}) => {
        const shardPayload = await this._buildCloudShardPayload(encryptionMode, passphraseOverride);
        const pushed = await ch.handle.pushPluginShard(
          CLOUD_SHARD_NAMESPACE,
          shardPayload,
          { expectedSha, revision: shardPayload.revision, force },
          consumerMeta,
        );
        writeCloudSyncConfigFile({
          encryptionMode,
          remoteEncryptionMode: encryptionMode,
          remoteSha: pushed.sha,
          remoteRevision: shardPayload.revision,
          lastCommitSha: pushed.commitSha,
          lastSyncAt: new Date().toISOString(),
          lastSyncDirection: force ? 'force-push' : 'push',
          lastSyncOk: true,
          lastSyncError: '',
          needsSecondaryPassphrase: false,
        }, this.storeOpts);
        return {
          ok: true,
          direction: force ? 'force-push' : 'push',
          sha: pushed.sha,
          commitSha: pushed.commitSha,
          filePath: pushed.filePath,
          revision: shardPayload.revision,
          encryptionMode,
        };
      };

      const applyPulledAndMaybePush = async (remote, { overwriteLocal = false, pushIfMerged = true } = {}) => {
        const unpacked = await this._unpackCloudShardPayload(remote.data, passphraseOverride);
        if (unpacked.needsSecondaryPassphrase) {
          writeCloudSyncConfigFile({
            encryptionMode: 'double-encrypted',
            remoteEncryptionMode: 'double-encrypted',
            remoteSha: remote.sha,
            remoteRevision: remote.revision,
            needsSecondaryPassphrase: true,
            lastSyncAt: new Date().toISOString(),
            lastSyncDirection: 'needs-passphrase',
            lastSyncOk: false,
            lastSyncError: '远端 2FA 分片已启用独立二次口令双层加密，请输入二次口令解锁恢复',
          }, this.storeOpts);
          this._emitState();
          return {
            ok: false,
            direction: 'needs-passphrase',
            needsSecondaryPassphrase: true,
            remoteSha: remote.sha,
            remoteRevision: remote.revision,
            filePath: remote.filePath,
            encryptionMode: 'double-encrypted',
          };
        }

        const effectiveMode = unpacked.encryptionMode;
        if (overwriteLocal || isLocalEmpty()) {
          this._vaultData = unpacked.vault;
          this._persistVault({ bumpRevision: false });
          writeCloudSyncConfigFile({
            encryptionMode: effectiveMode,
            remoteEncryptionMode: effectiveMode,
            remoteSha: remote.sha,
            remoteRevision: unpacked.vault.revision,
            lastSyncAt: new Date().toISOString(),
            lastSyncDirection: overwriteLocal ? 'force-pull' : 'pull',
            lastSyncOk: true,
            lastSyncError: '',
            needsSecondaryPassphrase: false,
          }, this.storeOpts);
          this._emitInventory({ action: 'cloud-pull' });
          this._emitState();
          return {
            ok: true,
            direction: overwriteLocal ? 'force-pull' : 'pull',
            sha: remote.sha,
            filePath: remote.filePath,
            revision: unpacked.vault.revision,
            encryptionMode: effectiveMode,
            count: this._vaultData.entries.length,
          };
        }

        // Merge local and remote via updatedAt + deletion tombstones
        const merged = merge2faVaultData(this._vaultData, unpacked.vault);
        this._vaultData = merged;
        this._persistVault({ bumpRevision: false });
        this._emitInventory({ action: 'cloud-merge' });

        if (!pushIfMerged) {
          writeCloudSyncConfigFile({
            encryptionMode: effectiveMode,
            remoteEncryptionMode: effectiveMode,
            remoteSha: remote.sha,
            remoteRevision: unpacked.vault.revision,
            lastSyncAt: new Date().toISOString(),
            lastSyncDirection: 'pull-merge',
            lastSyncOk: true,
            lastSyncError: '',
            needsSecondaryPassphrase: false,
          }, this.storeOpts);
          this._emitState();
          return {
            ok: true,
            direction: 'pull-merge',
            sha: remote.sha,
            filePath: remote.filePath,
            revision: merged.revision,
            encryptionMode: effectiveMode,
            count: this._vaultData.entries.length,
          };
        }

        const targetMode = cfg.encryptionMode === 'double-encrypted' || effectiveMode === 'double-encrypted'
          ? 'double-encrypted'
          : 'auth-shared';
        const pushed = await pushCurrent(targetMode, remote.sha);
        this._emitState();
        return {
          ...pushed,
          direction: 'merged-push',
          count: this._vaultData.entries.length,
        };
      };

      try {
        let result;
        const targetMode = encryptionModeOverride
          ? (encryptionModeOverride === 'double-encrypted' ? 'double-encrypted' : 'auth-shared')
          : (cfg.encryptionMode === 'double-encrypted' ? 'double-encrypted' : 'auth-shared');

        if (mode === 'force-push') {
          result = await pushCurrent(targetMode, '', { force: true });
        } else if (mode === 'push') {
          try {
            result = await pushCurrent(targetMode, cfg.remoteSha || '');
          } catch (err) {
            if (err?.code === 'AUTH_GITHUB_CONFLICT') {
              const latest = await ch.handle.pullPluginShard(CLOUD_SHARD_NAMESPACE, consumerMeta);
              if (latest.exists) {
                result = await applyPulledAndMaybePush(latest, { overwriteLocal: false, pushIfMerged: true });
              } else {
                result = await pushCurrent(targetMode, '');
              }
            } else {
              throw err;
            }
          }
        } else if (mode === 'pull' || mode === 'force-pull') {
          const remote = await ch.handle.pullPluginShard(CLOUD_SHARD_NAMESPACE, consumerMeta);
          if (!remote.exists) {
            throw create2faError('TFA_CLOUD_REMOTE_EMPTY', `远端私有仓库中尚未存在 ${remote.filePath}，可先点击「立即同步」初始化推送`, 404);
          }
          result = await applyPulledAndMaybePush(remote, {
            overwriteLocal: mode === 'force-pull',
            pushIfMerged: false,
          });
        } else if (mode === 'pull-if-newer') {
          const remote = await ch.handle.pullPluginShard(CLOUD_SHARD_NAMESPACE, consumerMeta);
          if (!remote.exists) {
            result = { ok: true, direction: 'noop', sha: '', filePath: remote.filePath, revision: this._vaultData.revision };
          } else if (cfg.remoteSha && remote.sha === cfg.remoteSha && !cfg.needsSecondaryPassphrase) {
            writeCloudSyncConfigFile({ lastSyncAt: new Date().toISOString(), lastSyncOk: true, lastSyncError: '' }, this.storeOpts);
            result = { ok: true, direction: 'up-to-date', sha: remote.sha, filePath: remote.filePath, revision: this._vaultData.revision };
          } else {
            result = await applyPulledAndMaybePush(remote, { overwriteLocal: false, pushIfMerged: !isLocalEmpty() });
          }
        } else {
          // Default bidirectional 'sync'
          const remote = await ch.handle.pullPluginShard(CLOUD_SHARD_NAMESPACE, consumerMeta);
          if (!remote.exists) {
            if (isLocalEmpty()) {
              result = { ok: true, direction: 'noop', sha: '', filePath: remote.filePath, revision: 0 };
            } else {
              result = await pushCurrent(targetMode, '');
            }
          } else if (cfg.remoteSha && remote.sha === cfg.remoteSha && !cfg.needsSecondaryPassphrase) {
            if (Number(this._vaultData.revision || 0) > Number(cfg.remoteRevision || 0)) {
              result = await pushCurrent(targetMode, remote.sha);
            } else {
              writeCloudSyncConfigFile({ lastSyncAt: new Date().toISOString(), lastSyncDirection: 'up-to-date', lastSyncOk: true, lastSyncError: '' }, this.storeOpts);
              result = { ok: true, direction: 'up-to-date', sha: remote.sha, filePath: remote.filePath, revision: this._vaultData.revision };
            }
          } else {
            result = await applyPulledAndMaybePush(remote, { overwriteLocal: false, pushIfMerged: true });
          }
        }

        appendAuditEntry({
          action: `cloud.${result.direction || mode}`,
          purpose: result.filePath || ch.shardFile,
          ok: Boolean(result.ok),
          errorCode: result.needsSecondaryPassphrase ? 'TFA_SECONDARY_PASSPHRASE_REQUIRED' : '',
        }, this.storeOpts);

        this._emitState();
        return {
          ...result,
          cloudSync: this.getCloudSyncSummary(),
        };
      } catch (err) {
        recordFail(err);
        appendAuditEntry({
          action: `cloud.${mode}`,
          purpose: ch.shardFile,
          ok: false,
          errorCode: err?.code || 'TFA_CLOUD_SYNC_ERROR',
        }, this.storeOpts);
        this._emitState();
        throw err;
      }
    });
  }
}
