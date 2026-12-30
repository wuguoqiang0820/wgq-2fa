import { appendAuditEntry } from './audit-log.js';
import { create2faError } from './crypto.js';
import { generateCodeForEntry, verifyEntryCode } from './otp.js';
import { isConsumerAllowed, matchEntries } from './vault-store.js';

export const SERVICE_NAME = 'wgq2fa';
export const CONTRACT_VERSION = 1;

function normalizeConsumerMeta(meta = {}) {
  const consumer = String(meta?.consumer || 'unknown').trim().slice(0, 120) || 'unknown';
  const purpose = String(meta?.purpose || 'generate-otp').trim().slice(0, 120) || 'generate-otp';
  const origin = meta?.origin === 'agent' ? 'agent' : 'ui';
  return { consumer, purpose, origin };
}

/**
 * Create the Cordis `wgq2fa` service exposed via `ctx.provide('wgq2fa', service)`.
 *
 * Security invariants:
 * - `getStatus()` and `listEntries()` NEVER return raw Base32 secrets or recovery codes.
 * - `generateCode()` and `verifyCode()` enforce unlocked vault state, `origin: 'agent'` policy
 *   (denied by default unless explicitly enabled in vault policy), and per-entry `allowedConsumers`,
 *   and write every access attempt to the audit log.
 */
export function createWgq2faService(sessionManager) {
  const storeOpts = sessionManager.storeOpts;

  function enforceOrigin(meta, action, entryId, entryLabel = '') {
    if (meta.origin === 'agent') {
      const policy = sessionManager.getPolicy();
      if (!policy.allowAgentGenerate) {
        appendAuditEntry({
          action,
          consumer: meta.consumer,
          purpose: meta.purpose,
          origin: meta.origin,
          entryId,
          entryLabel,
          ok: false,
          errorCode: 'TFA_FORBIDDEN_ORIGIN',
        }, storeOpts);
        throw create2faError('TFA_FORBIDDEN_ORIGIN', '安全策略禁止 Agent 直接获取 2FA 验证码', 403);
      }
    }
  }

  function enforceAllowedConsumer(record, meta, action) {
    if (!isConsumerAllowed(record.allowedConsumers, meta.consumer)) {
      appendAuditEntry({
        action,
        consumer: meta.consumer,
        purpose: meta.purpose,
        origin: meta.origin,
        entryId: record.id,
        entryLabel: `${record.issuer} (${record.account})`,
        ok: false,
        errorCode: 'TFA_FORBIDDEN_CONSUMER',
      }, storeOpts);
      throw create2faError(
        'TFA_FORBIDDEN_CONSUMER',
        `插件 ${meta.consumer} 不在令牌 "${record.issuer}" 的允许消费白名单中`,
        403,
      );
    }
  }

  return Object.freeze({
    version: CONTRACT_VERSION,

    getStatus() {
      const st = sessionManager.getStatus();
      return {
        version: CONTRACT_VERSION,
        state: st.state,
        unlocked: st.unlocked,
        protectionMode: st.protectionMode,
        expiresAt: st.expiresAt,
        counts: st.counts,
      };
    },

    listEntries(query = {}) {
      const st = sessionManager.getStatus();
      if (!st.unlocked) return [];
      const data = sessionManager.getVaultDataSnapshot();
      return matchEntries(data.entries, query);
    },

    async generateCode(id, rawMeta = {}, { timeMs = Date.now() } = {}) {
      const meta = normalizeConsumerMeta(rawMeta);
      const targetId = String(id || '').trim();
      try {
        sessionManager.requireUnlocked();
      } catch (err) {
        appendAuditEntry({
          action: 'otp.generate',
          consumer: meta.consumer,
          purpose: meta.purpose,
          origin: meta.origin,
          entryId: targetId,
          ok: false,
          errorCode: err.code || 'TFA_LOCKED',
        }, storeOpts);
        throw err;
      }

      enforceOrigin(meta, 'otp.generate', targetId);
      const data = sessionManager.getVaultDataSnapshot();
      const record = data.entries.find((e) => e.id === targetId);
      if (!record) {
        appendAuditEntry({
          action: 'otp.generate',
          consumer: meta.consumer,
          purpose: meta.purpose,
          origin: meta.origin,
          entryId: targetId,
          ok: false,
          errorCode: 'TFA_NOT_FOUND',
        }, storeOpts);
        throw create2faError('TFA_NOT_FOUND', `未找到 2FA 令牌: ${targetId}`, 404);
      }

      enforceAllowedConsumer(record, meta, 'otp.generate');

      const otp = generateCodeForEntry(record, timeMs);
      sessionManager.recordEntryUse(record.id);
      appendAuditEntry({
        action: 'otp.generate',
        consumer: meta.consumer,
        purpose: meta.purpose,
        origin: meta.origin,
        entryId: record.id,
        entryLabel: `${record.issuer} (${record.account})`,
        ok: true,
      }, storeOpts);

      return {
        id: record.id,
        issuer: record.issuer,
        account: record.account,
        type: record.type,
        digits: record.digits,
        ...otp,
      };
    },

    async verifyCode(id, token, rawMeta = {}, { timeMs = Date.now(), window = 1 } = {}) {
      const meta = normalizeConsumerMeta(rawMeta);
      const targetId = String(id || '').trim();
      sessionManager.requireUnlocked();
      enforceOrigin(meta, 'otp.verify', targetId);

      const data = sessionManager.getVaultDataSnapshot();
      const record = data.entries.find((e) => e.id === targetId);
      if (!record) {
        throw create2faError('TFA_NOT_FOUND', `未找到 2FA 令牌: ${targetId}`, 404);
      }
      enforceAllowedConsumer(record, meta, 'otp.verify');

      const result = verifyEntryCode(record, token, { timeMs, window });
      appendAuditEntry({
        action: 'otp.verify',
        consumer: meta.consumer,
        purpose: meta.purpose,
        origin: meta.origin,
        entryId: record.id,
        entryLabel: `${record.issuer} (${record.account})`,
        ok: result.valid,
        errorCode: result.valid ? '' : 'TFA_CODE_MISMATCH',
      }, storeOpts);
      return result;
    },
  });
}
