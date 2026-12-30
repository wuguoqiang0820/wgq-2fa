/**
 * Zero-dependency RFC-compliant 2FA / OTP Engine:
 * - RFC 4648 Base32 encode/decode
 * - RFC 4226 HOTP (SHA1 / SHA256 / SHA512, 6..8 digits)
 * - RFC 6238 TOTP (configurable period & skew window)
 * - Steam Guard 5-char TOTP
 * - Standard `otpauth://` URI parser & builder
 * - Google Authenticator `otpauth-migration://offline?data=...` protobuf batch parser
 */
import crypto from 'node:crypto';
import { create2faError } from './crypto.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const BASE32_LOOKUP = new Map();
for (let i = 0; i < BASE32_ALPHABET.length; i += 1) {
  BASE32_LOOKUP.set(BASE32_ALPHABET[i], i);
}

const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY';
export const ALLOWED_ALGORITHMS = Object.freeze(['SHA1', 'SHA256', 'SHA512']);
export const ALLOWED_TYPES = Object.freeze(['totp', 'hotp', 'steam']);

export function normalizeBase32Secret(raw) {
  const cleaned = String(raw || '')
    .toUpperCase()
    .replace(/[\s-]+/g, '')
    .replace(/=+$/g, '');
  if (!cleaned) {
    throw create2faError('TFA_INVALID_SECRET', '2FA 密钥（Base32）不能为空');
  }
  for (let i = 0; i < cleaned.length; i += 1) {
    if (!BASE32_LOOKUP.has(cleaned[i])) {
      throw create2faError('TFA_INVALID_SECRET', `2FA 密钥包含非法 Base32 字符: "${cleaned[i]}"`);
    }
  }
  // Base32 mod-8 lengths of 1, 3, 6 are structurally invalid (cannot form whole bytes)
  const rem = cleaned.length % 8;
  if (rem === 1 || rem === 3 || rem === 6) {
    throw create2faError('TFA_INVALID_SECRET', '2FA 密钥 Base32 长度无效');
  }
  const bytes = base32Decode(cleaned);
  if (bytes.length < 4) {
    throw create2faError('TFA_INVALID_SECRET', '2FA 密钥长度过短（至少 4 字节）');
  }
  return cleaned;
}

export function base32Decode(input) {
  const cleaned = String(input || '')
    .toUpperCase()
    .replace(/[\s-]+/g, '')
    .replace(/=+$/g, '');
  if (!cleaned) {
    throw create2faError('TFA_INVALID_SECRET', 'Base32 字符串不能为空');
  }
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (let i = 0; i < cleaned.length; i += 1) {
    const idx = BASE32_LOOKUP.get(cleaned[i]);
    if (idx === undefined) {
      throw create2faError('TFA_INVALID_SECRET', `非法 Base32 字符: "${cleaned[i]}"`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function base32Encode(buf) {
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function normalizeAlgorithm(raw) {
  const upper = String(raw || 'SHA1').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (upper === 'SHA1' || upper === 'HMACSHA1') return 'SHA1';
  if (upper === 'SHA256' || upper === 'HMACSHA256') return 'SHA256';
  if (upper === 'SHA512' || upper === 'HMACSHA512') return 'SHA512';
  throw create2faError('TFA_INVALID_ALGORITHM', `不支持的哈希算法: ${raw}（仅支持 SHA1/SHA256/SHA512）`);
}

function nodeHashName(algorithm) {
  const norm = normalizeAlgorithm(algorithm);
  if (norm === 'SHA256') return 'sha256';
  if (norm === 'SHA512') return 'sha512';
  return 'sha1';
}

export function normalizeDigits(raw, type = 'totp') {
  if (type === 'steam') return 5;
  const n = Number(raw ?? 6);
  if (!Number.isInteger(n) || n < 6 || n > 8) {
    throw create2faError('TFA_INVALID_DIGITS', '验证码位数仅支持 6、7 或 8 位');
  }
  return n;
}

export function normalizePeriod(raw) {
  const n = Number(raw ?? 30);
  if (!Number.isInteger(n) || n < 5 || n > 300) {
    throw create2faError('TFA_INVALID_PERIOD', 'TOTP 刷新周期须为 5 到 300 秒之间的整数');
  }
  return n;
}

export function normalizeCounter(raw) {
  const n = Number(raw ?? 0);
  if (!Number.isSafeInteger(n) || n < 0) {
    throw create2faError('TFA_INVALID_COUNTER', 'HOTP 计数器须为非负整数');
  }
  return n;
}

export function normalizeType(raw) {
  const t = String(raw || 'totp').toLowerCase().trim();
  if (t === 'totp' || t === 'hotp' || t === 'steam') return t;
  throw create2faError('TFA_INVALID_TYPE', `不支持的 2FA 类型: ${raw}`);
}

function counterToBuffer(counter) {
  const big = BigInt(normalizeCounter(counter));
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(big, 0);
  return buf;
}

function computeTruncatedInt(secretKeyBuf, counter, algorithm = 'SHA1') {
  const counterBuf = counterToBuffer(counter);
  const digest = crypto.createHmac(nodeHashName(algorithm), secretKeyBuf).update(counterBuf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  return (
    ((digest[offset] & 0x7f) << 24)
    | ((digest[offset + 1] & 0xff) << 16)
    | ((digest[offset + 2] & 0xff) << 8)
    | (digest[offset + 3] & 0xff)
  ) >>> 0;
}

/**
 * Generate an RFC 4226 HOTP code.
 * `secret` may be a Base32 string or a raw key Buffer.
 */
export function generateHotp(secret, counter, { digits = 6, algorithm = 'SHA1' } = {}) {
  const d = normalizeDigits(digits, 'hotp');
  const keyBuf = Buffer.isBuffer(secret) ? secret : base32Decode(secret);
  const binCode = computeTruncatedInt(keyBuf, counter, algorithm);
  const mod = 10 ** d;
  return String(binCode % mod).padStart(d, '0');
}

/**
 * Generate a 5-character Steam Guard TOTP code for a given time step.
 */
export function generateSteamCodeForStep(secret, step) {
  const keyBuf = Buffer.isBuffer(secret) ? secret : base32Decode(secret);
  let codePoint = computeTruncatedInt(keyBuf, step, 'SHA1');
  let out = '';
  for (let i = 0; i < 5; i += 1) {
    out += STEAM_ALPHABET[codePoint % STEAM_ALPHABET.length];
    codePoint = Math.floor(codePoint / STEAM_ALPHABET.length);
  }
  return out;
}

/**
 * Generate an RFC 6238 TOTP (or Steam Guard) code + next window code + countdown metadata.
 */
export function generateTotp(
  secret,
  {
    type = 'totp',
    timeMs = Date.now(),
    period = 30,
    digits = 6,
    algorithm = 'SHA1',
    skew = 0,
  } = {},
) {
  const normType = normalizeType(type);
  const p = normType === 'steam' ? 30 : normalizePeriod(period);
  const d = normalizeDigits(digits, normType);
  const alg = normType === 'steam' ? 'SHA1' : normalizeAlgorithm(algorithm);
  const epochSec = Math.floor(Number(timeMs) / 1000);
  const step = Math.floor(epochSec / p) + Number(skew || 0);
  const elapsedInPeriod = ((epochSec % p) + p) % p;
  const remainingSeconds = p - elapsedInPeriod;
  const validUntilMs = (Math.floor(epochSec / p) + 1) * p * 1000;

  const keyBuf = Buffer.isBuffer(secret) ? secret : base32Decode(secret);
  let code;
  let nextCode;
  if (normType === 'steam') {
    code = generateSteamCodeForStep(keyBuf, step);
    nextCode = generateSteamCodeForStep(keyBuf, step + 1);
  } else {
    code = generateHotp(keyBuf, step, { digits: d, algorithm: alg });
    nextCode = generateHotp(keyBuf, step + 1, { digits: d, algorithm: alg });
  }

  return {
    code,
    nextCode,
    step,
    period: p,
    remainingSeconds,
    validUntilMs,
  };
}

/**
 * Generate live code metadata for any stored 2FA entry (TOTP, HOTP, or Steam).
 */
export function generateCodeForEntry(entry, timeMs = Date.now()) {
  const type = normalizeType(entry.type);
  if (type === 'hotp') {
    const counter = normalizeCounter(entry.counter);
    const code = generateHotp(entry.secret, counter, {
      digits: entry.digits,
      algorithm: entry.algorithm,
    });
    return {
      code,
      nextCode: '',
      step: counter,
      period: null,
      remainingSeconds: null,
      validUntilMs: null,
      counter,
    };
  }
  return generateTotp(entry.secret, {
    type,
    timeMs,
    period: entry.period,
    digits: entry.digits,
    algorithm: entry.algorithm,
  });
}

function timingSafeStringEqual(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Verify a candidate OTP code in constant time across [-window, +window] steps.
 */
export function verifyEntryCode(entry, candidateToken, { timeMs = Date.now(), window = 1 } = {}) {
  const clean = String(candidateToken || '').replace(/[\s-]+/g, '').toUpperCase();
  if (!clean) return { valid: false, delta: null };
  const type = normalizeType(entry.type);
  const w = Math.min(Math.max(Number(window ?? 1), 0), 5);

  if (type === 'hotp') {
    const baseCounter = normalizeCounter(entry.counter);
    for (let delta = 0; delta <= w; delta += 1) {
      const expected = generateHotp(entry.secret, baseCounter + delta, {
        digits: entry.digits,
        algorithm: entry.algorithm,
      });
      if (timingSafeStringEqual(clean, expected)) {
        return { valid: true, delta };
      }
    }
    return { valid: false, delta: null };
  }

  for (let delta = -w; delta <= w; delta += 1) {
    const { code } = generateTotp(entry.secret, {
      type,
      timeMs,
      period: entry.period,
      digits: entry.digits,
      algorithm: entry.algorithm,
      skew: delta,
    });
    if (timingSafeStringEqual(clean, code.toUpperCase())) {
      return { valid: true, delta };
    }
  }
  return { valid: false, delta: null };
}

function safeDecodeURIComponent(str) {
  try {
    return decodeURIComponent(str);
  } catch {
    throw create2faError('TFA_INVALID_URI', 'otpauth:// URI 标签包含无效的百分号转义序列');
  }
}

/**
 * Parse a standard `otpauth://totp/...` or `otpauth://hotp/...` URI.
 */
export function parseOtpAuthUri(rawUri) {
  const text = String(rawUri || '').trim();
  if (!text.toLowerCase().startsWith('otpauth://')) {
    throw create2faError('TFA_INVALID_URI', 'URI 必须以 otpauth:// 开头');
  }
  let url;
  try {
    url = new URL(text);
  } catch {
    throw create2faError('TFA_INVALID_URI', '无法解析 otpauth:// URI 格式');
  }

  const hostType = url.hostname.toLowerCase();
  if (hostType !== 'totp' && hostType !== 'hotp') {
    throw create2faError('TFA_INVALID_URI', `不支持的 otpauth 类型: ${hostType}`);
  }

  const rawLabel = safeDecodeURIComponent(url.pathname.replace(/^\/+/, ''));
  let labelIssuer = '';
  let account = rawLabel;
  const colonIdx = rawLabel.indexOf(':');
  if (colonIdx >= 0) {
    labelIssuer = rawLabel.slice(0, colonIdx).trim();
    account = rawLabel.slice(colonIdx + 1).trim();
  }

  const paramIssuer = (url.searchParams.get('issuer') || '').trim();
  const issuer = paramIssuer || labelIssuer || account || '未命名服务';
  const finalAccount = account || issuer;

  const secret = normalizeBase32Secret(url.searchParams.get('secret') || '');
  const isSteam =
    url.searchParams.get('encoder')?.toLowerCase() === 'steam'
    || issuer.toLowerCase() === 'steam';
  const type = isSteam ? 'steam' : hostType;
  const algorithm = isSteam ? 'SHA1' : normalizeAlgorithm(url.searchParams.get('algorithm') || 'SHA1');
  const digits = normalizeDigits(url.searchParams.get('digits') || (isSteam ? 5 : 6), type);
  const period = type === 'hotp' ? 30 : normalizePeriod(url.searchParams.get('period') || 30);
  const counter = type === 'hotp' ? normalizeCounter(url.searchParams.get('counter') || 0) : 0;

  return {
    type,
    issuer,
    account: finalAccount,
    secret,
    algorithm,
    digits,
    period,
    counter,
  };
}

/**
 * Build a standard `otpauth://` URI for export or authenticator app migration.
 */
export function buildOtpAuthUri(entry) {
  const type = normalizeType(entry.type);
  const uriType = type === 'hotp' ? 'hotp' : 'totp';
  const issuer = String(entry.issuer || '').trim();
  const account = String(entry.account || '').trim();
  const label = issuer && account && issuer !== account
    ? `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`
    : encodeURIComponent(account || issuer || 'account');

  const params = new URLSearchParams();
  params.set('secret', normalizeBase32Secret(entry.secret));
  if (issuer) params.set('issuer', issuer);
  if (type === 'steam') {
    params.set('encoder', 'steam');
    params.set('digits', '5');
    params.set('period', '30');
  } else {
    params.set('algorithm', normalizeAlgorithm(entry.algorithm || 'SHA1'));
    params.set('digits', String(normalizeDigits(entry.digits || 6, type)));
    if (type === 'hotp') {
      params.set('counter', String(normalizeCounter(entry.counter || 0)));
    } else {
      params.set('period', String(normalizePeriod(entry.period || 30)));
    }
  }
  return `otpauth://${uriType}/${label}?${params.toString()}`;
}

// --- Minimal zero-dep Protobuf wire decoder for Google Authenticator `otpauth-migration://` ---

function readVarint(buf, offset) {
  let result = 0n;
  let shift = 0n;
  let pos = offset;
  while (pos < buf.length) {
    const byte = buf[pos];
    pos += 1;
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result, nextOffset: pos };
    }
    shift += 7n;
    if (shift > 70n) {
      throw create2faError('TFA_INVALID_MIGRATION', 'Migration protobuf varint 溢出');
    }
  }
  throw create2faError('TFA_INVALID_MIGRATION', 'Migration protobuf 数据截断');
}

function skipField(buf, offset, wireType) {
  if (wireType === 0) {
    return readVarint(buf, offset).nextOffset;
  }
  if (wireType === 1) {
    if (offset + 8 > buf.length) {
      throw create2faError('TFA_INVALID_MIGRATION', 'Migration protobuf 64位字段截断');
    }
    return offset + 8;
  }
  if (wireType === 2) {
    const { value: len, nextOffset } = readVarint(buf, offset);
    const nLen = Number(len);
    if (!Number.isSafeInteger(nLen) || nLen < 0 || nextOffset + nLen > buf.length) {
      throw create2faError('TFA_INVALID_MIGRATION', 'Migration protobuf 变长字段越界');
    }
    return nextOffset + nLen;
  }
  if (wireType === 5) {
    if (offset + 4 > buf.length) {
      throw create2faError('TFA_INVALID_MIGRATION', 'Migration protobuf 32位字段截断');
    }
    return offset + 4;
  }
  throw create2faError('TFA_INVALID_MIGRATION', `未知 protobuf wireType: ${wireType}`);
}

function readLengthDelimited(buf, offset) {
  const lenRes = readVarint(buf, offset);
  const len = Number(lenRes.value);
  const start = lenRes.nextOffset;
  if (!Number.isSafeInteger(len) || len < 0 || start + len > buf.length) {
    throw create2faError('TFA_INVALID_MIGRATION', 'Migration protobuf 字段长度越界');
  }
  return {
    slice: buf.subarray(start, start + len),
    nextOffset: start + len,
  };
}

function decodeOtpParameters(buf) {
  let pos = 0;
  let secretBytes = null;
  let name = '';
  let issuer = '';
  let algorithmEnum = 1;
  let digitsEnum = 1;
  let typeEnum = 2;
  let counter = 0;

  while (pos < buf.length) {
    const tagRes = readVarint(buf, pos);
    pos = tagRes.nextOffset;
    const tag = Number(tagRes.value);
    const fieldNumber = tag >>> 3;
    const wireType = tag & 0x07;

    if (fieldNumber === 1 && wireType === 2) {
      const f = readLengthDelimited(buf, pos);
      secretBytes = f.slice;
      pos = f.nextOffset;
    } else if (fieldNumber === 2 && wireType === 2) {
      const f = readLengthDelimited(buf, pos);
      name = f.slice.toString('utf8');
      pos = f.nextOffset;
    } else if (fieldNumber === 3 && wireType === 2) {
      const f = readLengthDelimited(buf, pos);
      issuer = f.slice.toString('utf8');
      pos = f.nextOffset;
    } else if (fieldNumber === 4 && wireType === 0) {
      const v = readVarint(buf, pos);
      algorithmEnum = Number(v.value);
      pos = v.nextOffset;
    } else if (fieldNumber === 5 && wireType === 0) {
      const v = readVarint(buf, pos);
      digitsEnum = Number(v.value);
      pos = v.nextOffset;
    } else if (fieldNumber === 6 && wireType === 0) {
      const v = readVarint(buf, pos);
      typeEnum = Number(v.value);
      pos = v.nextOffset;
    } else if (fieldNumber === 7 && wireType === 0) {
      const v = readVarint(buf, pos);
      counter = Number(v.value);
      pos = v.nextOffset;
    } else {
      pos = skipField(buf, pos, wireType);
    }
  }

  if (!secretBytes || secretBytes.length === 0) {
    throw create2faError('TFA_INVALID_MIGRATION', 'Migration 条目缺少密钥字节');
  }

  let parsedIssuer = issuer.trim();
  let parsedAccount = name.trim();
  if (parsedAccount.includes(':')) {
    const idx = parsedAccount.indexOf(':');
    const prefix = parsedAccount.slice(0, idx).trim();
    const rest = parsedAccount.slice(idx + 1).trim();
    if (!parsedIssuer && prefix) parsedIssuer = prefix;
    if (rest) parsedAccount = rest;
  }

  const algMap = { 0: 'SHA1', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512' };
  const algorithm = algMap[algorithmEnum];
  if (!algorithm) {
    throw create2faError('TFA_INVALID_MIGRATION', `不支持的 Migration 哈希算法枚举: ${algorithmEnum}`);
  }
  const digits = digitsEnum === 2 ? 8 : 6;
  const type = typeEnum === 1 ? 'hotp' : 'totp';
  const secret = normalizeBase32Secret(base32Encode(secretBytes));

  return {
    type,
    issuer: parsedIssuer || parsedAccount || '未命名服务',
    account: parsedAccount || parsedIssuer || 'default',
    secret,
    algorithm,
    digits,
    period: 30,
    counter: type === 'hotp' ? normalizeCounter(counter) : 0,
  };
}

/**
 * Parse a Google Authenticator `otpauth-migration://offline?data=...` URI.
 */
export function parseGoogleMigrationUri(rawUri) {
  const text = String(rawUri || '').trim();
  if (!text.toLowerCase().startsWith('otpauth-migration://')) {
    throw create2faError('TFA_INVALID_MIGRATION', 'URI 必须以 otpauth-migration:// 开头');
  }
  let url;
  try {
    url = new URL(text);
  } catch {
    throw create2faError('TFA_INVALID_MIGRATION', '无法解析 otpauth-migration:// URI');
  }
  const rawData = url.searchParams.get('data');
  if (!rawData) {
    throw create2faError('TFA_INVALID_MIGRATION', 'otpauth-migration URI 缺少 data 参数');
  }
  const b64 = rawData.replace(/ /g, '+').replace(/-/g, '+').replace(/_/g, '/');
  const buf = Buffer.from(b64, 'base64');
  if (buf.length === 0) {
    throw create2faError('TFA_INVALID_MIGRATION', 'otpauth-migration data 解码为空');
  }

  const entries = [];
  let pos = 0;
  while (pos < buf.length) {
    const tagRes = readVarint(buf, pos);
    pos = tagRes.nextOffset;
    const tag = Number(tagRes.value);
    const fieldNumber = tag >>> 3;
    const wireType = tag & 0x07;

    if (fieldNumber === 1 && wireType === 2) {
      const lenRes = readVarint(buf, pos);
      const len = Number(lenRes.value);
      pos = lenRes.nextOffset;
      if (pos + len > buf.length) {
        throw create2faError('TFA_INVALID_MIGRATION', 'Migration 条目长度越界');
      }
      const sub = buf.subarray(pos, pos + len);
      pos += len;
      entries.push(decodeOtpParameters(sub));
    } else {
      pos = skipField(buf, pos, wireType);
    }
  }

  if (entries.length === 0) {
    throw create2faError('TFA_INVALID_MIGRATION', 'Migration 数据中未解析出任何 2FA 令牌');
  }
  return entries;
}

/**
 * Parse a free-form multi-line import payload containing one or more
 * `otpauth://` and/or `otpauth-migration://` URIs.
 */
export function parseBatchImportText(rawText) {
  const lines = String(rawText || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'));

  const entries = [];
  const errors = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lower = line.toLowerCase();
    try {
      if (lower.startsWith('otpauth-migration://')) {
        const batch = parseGoogleMigrationUri(line);
        for (const item of batch) {
          entries.push({ ...item, source: 'google-migration', lineNumber: i + 1 });
        }
      } else if (lower.startsWith('otpauth://')) {
        entries.push({ ...parseOtpAuthUri(line), source: 'otpauth', lineNumber: i + 1 });
      } else {
        errors.push({ lineNumber: i + 1, line: line.slice(0, 60), error: '不是有效的 otpauth:// 或 otpauth-migration:// URI' });
      }
    } catch (err) {
      errors.push({ lineNumber: i + 1, line: line.slice(0, 60), error: err?.message || String(err) });
    }
  }

  return { entries, errors };
}
