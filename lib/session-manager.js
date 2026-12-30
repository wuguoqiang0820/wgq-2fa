import crypto from 'node:crypto';
import { appendAuditEntry } from './audit-log.js';
import {
  BACKUP_FORMAT,
  DEFAULT_KDF_PARAMS,
  HKDF_VAULT_INFO,
  VAULT_FORMAT,
  create2faError,
  decryptEnvelope,
  decryptPortableBackup,
  deriveKeyFromPassphrase,
  encryptEnvelope,
  encryptPortableBackup,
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
  entryDedupKey,
  normalizeEntryInput,
  readPolicyFile,
  readVaultEnvelopeFile,
  resolveSealRootKey,
  toEntrySummary,
  writePolicyFile,
  writeVaultEnvelopeFile,
} from './vault-store.js';

export class TotpVaultSessionManager {
  constructor(options = {}) {
    this.ctx = options.ctx || null;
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
        normalized.push(normalizeEntryInput(item, item));
      } catch {
        // skip corrupted single item rather than bricking entire vault
      }
    }
    return {
      schemaVersion: Number(raw?.schemaVersion) || 1,
      revision: Number(raw?.revision) || 0,
      updatedAt: String(raw?.updatedAt || new Date().toISOString()),
      entries: normalized,
    };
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

  _persistVault() {
    this.requireUnlocked();
    this._vaultData.revision = Number(this._vaultData.revision || 0) + 1;
    this._vaultData.updatedAt = new Date().toISOString();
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
    this._vaultData.entries.push(entry);
    this._persistVault();
    appendAuditEntry({
      action: 'entry.create',
      entryId: entry.id,
      entryLabel: `${entry.issuer} (${entry.account})`,
      ok: true,
    }, this.storeOpts);
    this._emitInventory({ action: 'create', id: entry.id });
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
    this._persistVault();
    appendAuditEntry({
      action: 'entry.delete',
      entryId: removed.id,
      entryLabel: `${removed.issuer} (${removed.account})`,
      ok: true,
    }, this.storeOpts);
    this._emitInventory({ action: 'delete', id: removed.id });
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
    this._persistVault();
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
    }

    appendAuditEntry({
      action: 'backup.import',
      purpose: `added=${added},updated=${updated},skipped=${skipped}`,
      ok: true,
    }, this.storeOpts);

    return { added, updated, skipped, totalInBackup: incoming.length };
  }
}
