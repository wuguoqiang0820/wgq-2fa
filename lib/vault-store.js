import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { create2faError } from './crypto.js';
import {
  normalizeAlgorithm,
  normalizeBase32Secret,
  normalizeCounter,
  normalizeDigits,
  normalizePeriod,
  normalizeType,
} from './otp.js';
import {
  resolveDataDir,
  resolvePolicyPath,
  resolveSealKeyPath,
  resolveVaultPath,
} from './paths.js';

export const VAULT_DATA_SCHEMA_VERSION = 1;
const CREDENTIAL_SEAL_KEY = 'wgq-2fa/local-seal-root';

export const DEFAULT_GROUPS = Object.freeze([
  '云服务',
  '开发',
  '工作',
  '金融',
  '社交',
  '其他',
]);

export function defaultPolicy() {
  return {
    schemaVersion: 1,
    autoLockMinutes: 0, // 0 = no idle auto-lock; 1..1440 = auto-lock after idle minutes
    allowAgentGenerate: false, // block origin:'agent' cross-plugin OTP generation by default
    showNextCode: true,
    blurCodesByDefault: false,
  };
}

export function normalizePolicy(input = {}) {
  const base = defaultPolicy();
  const autoLockRaw = Number(input?.autoLockMinutes);
  const autoLockMinutes = Number.isFinite(autoLockRaw)
    ? Math.max(0, Math.min(1440, Math.floor(autoLockRaw)))
    : base.autoLockMinutes;
  return {
    schemaVersion: 1,
    autoLockMinutes,
    allowAgentGenerate: Boolean(input?.allowAgentGenerate),
    showNextCode: input?.showNextCode === undefined ? base.showNextCode : Boolean(input.showNextCode),
    blurCodesByDefault: Boolean(input?.blurCodesByDefault),
  };
}

export function defaultVaultData() {
  return {
    schemaVersion: VAULT_DATA_SCHEMA_VERSION,
    revision: 0,
    updatedAt: new Date().toISOString(),
    entries: [],
  };
}

export function normalizeStringList(raw, { maxItems = 32, maxLen = 64 } = {}) {
  const arr = Array.isArray(raw)
    ? raw
    : typeof raw === 'string'
      ? raw.split(/[,，\n]+/)
      : [];
  const seen = new Set();
  const out = [];
  for (const item of arr) {
    const clean = String(item || '').trim().slice(0, maxLen);
    if (!clean || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
    if (out.length >= maxItems) break;
  }
  return out;
}

export function normalizeRecoveryCodes(raw) {
  if (raw === undefined || raw === null) return [];
  const list = Array.isArray(raw)
    ? raw
    : typeof raw === 'string'
      ? raw.split(/\r?\n/)
      : [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    if (typeof item === 'string') {
      const code = item.trim().slice(0, 128);
      if (!code || seen.has(code)) continue;
      seen.add(code);
      out.push({
        id: crypto.randomUUID(),
        code,
        used: false,
        usedAt: null,
      });
    } else if (item && typeof item === 'object') {
      const code = String(item.code || '').trim().slice(0, 128);
      if (!code || seen.has(code)) continue;
      seen.add(code);
      out.push({
        id: String(item.id || crypto.randomUUID()).trim().slice(0, 64),
        code,
        used: Boolean(item.used),
        usedAt: item.used && item.usedAt ? String(item.usedAt) : null,
      });
    }
    if (out.length >= 64) break;
  }
  return out;
}

export function normalizeEntryInput(input = {}, existing = null) {
  const now = new Date().toISOString();
  const type = normalizeType(input.type ?? existing?.type ?? 'totp');
  const issuer = String(input.issuer ?? existing?.issuer ?? '').trim().slice(0, 120);
  const account = String(input.account ?? existing?.account ?? '').trim().slice(0, 160);
  if (!issuer && !account) {
    throw create2faError('TFA_INVALID_ENTRY', '发行方（服务名称）和账号标识不能同时为空');
  }

  let secret;
  if (input.secret !== undefined && String(input.secret).trim() !== '') {
    secret = normalizeBase32Secret(input.secret);
  } else if (existing?.secret) {
    secret = normalizeBase32Secret(existing.secret);
  } else {
    throw create2faError('TFA_INVALID_SECRET', '新增 2FA 令牌必须提供有效的 Base32 密钥');
  }

  const algorithm = type === 'steam'
    ? 'SHA1'
    : normalizeAlgorithm(input.algorithm ?? existing?.algorithm ?? 'SHA1');
  const digits = normalizeDigits(input.digits ?? existing?.digits ?? (type === 'steam' ? 5 : 6), type);
  const period = type === 'hotp'
    ? 30
    : type === 'steam'
      ? 30
      : normalizePeriod(input.period ?? existing?.period ?? 30);
  const counter = type === 'hotp'
    ? normalizeCounter(input.counter ?? existing?.counter ?? 0)
    : 0;

  const groupRaw = String(input.group ?? existing?.group ?? '其他').trim().slice(0, 40);
  const group = groupRaw || '其他';
  const tags = input.tags !== undefined
    ? normalizeStringList(input.tags, { maxItems: 16, maxLen: 32 })
    : (existing?.tags || []);
  const allowedConsumers = input.allowedConsumers !== undefined
    ? normalizeStringList(input.allowedConsumers, { maxItems: 32, maxLen: 120 })
    : (existing?.allowedConsumers || []);
  const note = String(input.note ?? existing?.note ?? '').trim().slice(0, 500);
  const favorite = input.favorite !== undefined ? Boolean(input.favorite) : Boolean(existing?.favorite);

  let recoveryCodes;
  if (input.clearRecoveryCodes === true) {
    recoveryCodes = [];
  } else if (input.recoveryCodes !== undefined) {
    recoveryCodes = normalizeRecoveryCodes(input.recoveryCodes);
  } else {
    recoveryCodes = existing?.recoveryCodes ? existing.recoveryCodes.map((r) => ({ ...r })) : [];
  }

  return {
    id: existing?.id || String(input.id || crypto.randomUUID()),
    issuer: issuer || account,
    account: account || issuer,
    type,
    secret,
    algorithm,
    digits,
    period,
    counter,
    group,
    tags,
    favorite,
    note,
    allowedConsumers,
    recoveryCodes,
    createdAt: existing?.createdAt || now,
    updatedAt: now,
    lastUsedAt: existing?.lastUsedAt || null,
    useCount: Number(existing?.useCount || 0),
  };
}

export function entryDedupKey(entry) {
  const material = [
    normalizeType(entry.type || 'totp'),
    normalizeBase32Secret(entry.secret),
    normalizeAlgorithm(entry.algorithm || 'SHA1'),
    normalizeDigits(entry.digits || 6, entry.type || 'totp'),
    entry.type === 'hotp' ? 'hotp' : String(normalizePeriod(entry.period || 30)),
  ].join('|');
  return crypto.createHash('sha256').update(material, 'utf8').digest('hex').slice(0, 32);
}

/**
 * Safe summary projection: NEVER exposes Base32 secret or plaintext recovery codes.
 */
export function toEntrySummary(entry) {
  const codes = Array.isArray(entry.recoveryCodes) ? entry.recoveryCodes : [];
  const remaining = codes.filter((c) => !c.used).length;
  return {
    id: entry.id,
    issuer: entry.issuer,
    account: entry.account,
    type: entry.type,
    algorithm: entry.algorithm,
    digits: entry.digits,
    period: entry.type === 'hotp' ? null : entry.period,
    counter: entry.type === 'hotp' ? entry.counter : null,
    group: entry.group || '其他',
    tags: [...(entry.tags || [])],
    favorite: Boolean(entry.favorite),
    note: entry.note || '',
    allowedConsumers: [...(entry.allowedConsumers || [])],
    recoverySummary: {
      total: codes.length,
      remaining,
    },
    createdAt: entry.createdAt,
    updatedAt: entry.updatedAt,
    lastUsedAt: entry.lastUsedAt || null,
    useCount: Number(entry.useCount || 0),
  };
}

export function isConsumerAllowed(allowedConsumers, consumer) {
  if (!Array.isArray(allowedConsumers) || allowedConsumers.length === 0) return true;
  const clean = String(consumer || '').trim();
  if (!clean) return false;
  return allowedConsumers.includes('*') || allowedConsumers.includes(clean);
}

export function matchEntries(entries, query = {}) {
  const list = Array.isArray(entries) ? entries : [];
  const q = String(query?.q || query?.search || '').trim().toLowerCase();
  const issuerFilter = String(query?.issuer || '').trim().toLowerCase();
  const groupFilter = String(query?.group || '').trim();
  const tagFilter = String(query?.tag || '').trim().toLowerCase();
  const favoriteOnly = query?.favorite === true;
  const consumer = String(query?.consumer || '').trim();

  return list
    .filter((entry) => {
      if (consumer && !isConsumerAllowed(entry.allowedConsumers, consumer)) return false;
      if (favoriteOnly && !entry.favorite) return false;
      if (groupFilter && entry.group !== groupFilter) return false;
      if (issuerFilter && !entry.issuer.toLowerCase().includes(issuerFilter)) return false;
      if (tagFilter && !(entry.tags || []).some((t) => t.toLowerCase() === tagFilter)) return false;
      if (q) {
        const hay = [
          entry.issuer,
          entry.account,
          entry.group,
          entry.note,
          ...(entry.tags || []),
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    })
    .map(toEntrySummary);
}

export function atomicWriteJson(filePath, data) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`;
  fs.writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, filePath);
}

export function readJsonIfExists(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const raw = fs.readFileSync(filePath, 'utf8');
  return JSON.parse(raw);
}

export function readPolicyFile(storeOpts = {}) {
  const dataDir = resolveDataDir(storeOpts.dataDir, storeOpts.env, storeOpts.homeDir);
  const file = resolvePolicyPath(dataDir);
  try {
    const parsed = readJsonIfExists(file);
    return normalizePolicy(parsed || {});
  } catch {
    return defaultPolicy();
  }
}

export function writePolicyFile(policy, storeOpts = {}) {
  const dataDir = resolveDataDir(storeOpts.dataDir, storeOpts.env, storeOpts.homeDir);
  const file = resolvePolicyPath(dataDir);
  const norm = normalizePolicy(policy);
  atomicWriteJson(file, norm);
  return norm;
}

export function readVaultEnvelopeFile(storeOpts = {}) {
  const dataDir = resolveDataDir(storeOpts.dataDir, storeOpts.env, storeOpts.homeDir);
  const file = resolveVaultPath(dataDir);
  return readJsonIfExists(file);
}

export function writeVaultEnvelopeFile(envelope, storeOpts = {}) {
  const dataDir = resolveDataDir(storeOpts.dataDir, storeOpts.env, storeOpts.homeDir);
  const file = resolveVaultPath(dataDir);
  atomicWriteJson(file, envelope);
  return file;
}

/**
 * Resolve or initialize the 32-byte machine seal root key used ONLY for `local-seal` mode.
 * Prefers official DSH `ctx.credentials` when mounted; falls back to 0600 `.seal-key`.
 */
export async function resolveSealRootKey(ctx, storeOpts = {}) {
  const credentials = typeof ctx?.get === 'function' ? ctx.get('credentials') : ctx?.credentials;
  const dataDir = resolveDataDir(storeOpts.dataDir, storeOpts.env, storeOpts.homeDir);
  const file = resolveSealKeyPath(dataDir);

  if (credentials && typeof credentials.readRecord === 'function') {
    try {
      const rec = await credentials.readRecord(CREDENTIAL_SEAL_KEY);
      const b64 = rec?.kind === 'grant' ? rec?.payload?.keyB64 : '';
      if (typeof b64 === 'string' && b64) {
        const buf = Buffer.from(b64, 'base64');
        if (buf.length === 32) return buf;
      }
    } catch {
      // fall through to local file
    }
  }

  if (fs.existsSync(file)) {
    try {
      const raw = fs.readFileSync(file, 'utf8').trim();
      const buf = Buffer.from(raw, 'base64');
      if (buf.length === 32) {
        if (credentials && typeof credentials.modifyRecord === 'function') {
          await credentials.modifyRecord(CREDENTIAL_SEAL_KEY, () => ({
            kind: 'grant',
            payload: { keyB64: buf.toString('base64') },
          })).catch(() => {});
        }
        return buf;
      }
    } catch {
      // fall through and regenerate only if unreadable
    }
  }

  const fresh = crypto.randomBytes(32);
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const tmp = `${file}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmp, `${fresh.toString('base64')}\n`, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, file);

  if (credentials && typeof credentials.modifyRecord === 'function') {
    await credentials.modifyRecord(CREDENTIAL_SEAL_KEY, () => ({
      kind: 'grant',
      payload: { keyB64: fresh.toString('base64') },
    })).catch(() => {});
  }
  return fresh;
}
