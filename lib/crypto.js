import crypto from 'node:crypto';

export const VAULT_FORMAT = 'wgq-dsh-2fa-vault';
export const BACKUP_FORMAT = 'wgq-dsh-2fa-backup';
export const CLOUD_INNER_FORMAT = 'wgq-dsh-2fa-cloud-inner';
export const CLOUD_SECRET_SEAL_FORMAT = 'wgq-dsh-2fa-cloud-pass-seal';
export const ENVELOPE_VERSION = 1;
export const HKDF_VAULT_INFO = 'wgq-dsh-2fa:vault-v1:enc';
export const HKDF_BACKUP_INFO = 'wgq-dsh-2fa:backup-v1:enc';
export const HKDF_CLOUD_INNER_INFO = 'wgq-dsh-2fa:cloud-inner-v1:enc';
export const HKDF_CLOUD_SECRET_SEAL_INFO = 'wgq-dsh-2fa:cloud-pass-seal-v1';

/**
 * Strong memory-hard KDF parameters (scrypt N=65536, r=8, p=1 => 64 MiB work factor).
 */
export const DEFAULT_KDF_PARAMS = Object.freeze({
  name: 'scrypt',
  N: 65536,
  r: 8,
  p: 1,
  keyLen: 32,
  maxmem: 128 * 1024 * 1024,
});

const PASSPHRASE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';

export function create2faError(code, message, statusCode = 400, details = undefined) {
  const err = new Error(message);
  err.code = code;
  err.statusCode = statusCode;
  if (details !== undefined) err.details = details;
  return err;
}

export function validatePassphrase(passphrase) {
  if (typeof passphrase !== 'string') {
    throw create2faError('TFA_INVALID_PASSPHRASE', '加密口令必须为字符串');
  }
  if (passphrase.includes('\0')) {
    throw create2faError('TFA_INVALID_PASSPHRASE', '加密口令不能包含空字节');
  }
  if (passphrase.length < 8) {
    throw create2faError('TFA_WEAK_PASSPHRASE', '加密口令长度至少为 8 位');
  }
  if (passphrase.length > 256) {
    throw create2faError('TFA_INVALID_PASSPHRASE', '加密口令长度不能超过 256 位');
  }
  return passphrase;
}

/**
 * Generate a CSPRNG high-entropy human-copyable passphrase (~140 bits entropy).
 * Format: XXXXXX-XXXXXX-XXXXXX-XXXXXX
 */
export function generateStrongPassphrase() {
  const groups = [];
  const alphabetLen = PASSPHRASE_ALPHABET.length;
  const limit = Math.floor(256 / alphabetLen) * alphabetLen;
  for (let g = 0; g < 4; g += 1) {
    let part = '';
    while (part.length < 6) {
      const byte = crypto.randomBytes(1)[0];
      if (byte >= limit) continue;
      part += PASSPHRASE_ALPHABET[byte % alphabetLen];
    }
    groups.push(part);
  }
  return groups.join('-');
}

export function normalizeKdfParams(input = {}) {
  const N = Number(input.N) || DEFAULT_KDF_PARAMS.N;
  const r = Number(input.r) || DEFAULT_KDF_PARAMS.r;
  const p = Number(input.p) || DEFAULT_KDF_PARAMS.p;
  const keyLen = Number(input.keyLen) || DEFAULT_KDF_PARAMS.keyLen;
  if (N < 1024 || (N & (N - 1)) !== 0) {
    throw create2faError('TFA_CORRUPT_VAULT', '无效的 scrypt N 参数', 500);
  }
  if (r < 1 || r > 64 || p < 1 || p > 16 || keyLen !== 32) {
    throw create2faError('TFA_CORRUPT_VAULT', '无效的 scrypt 参数', 500);
  }
  const minMem = Math.max(DEFAULT_KDF_PARAMS.maxmem, 128 * N * r * 2);
  return { name: 'scrypt', N, r, p, keyLen, maxmem: minMem };
}

export function deriveKeyFromPassphrase(passphrase, saltBuf, kdfInput = DEFAULT_KDF_PARAMS) {
  const kdf = normalizeKdfParams(kdfInput);
  return new Promise((resolve, reject) => {
    crypto.scrypt(
      passphrase,
      saltBuf,
      kdf.keyLen,
      { N: kdf.N, r: kdf.r, p: kdf.p, maxmem: kdf.maxmem },
      (err, derived) => {
        if (err) reject(err);
        else resolve(derived);
      },
    );
  });
}

function deriveSubkey(rootKeyBuf, saltBuf, info) {
  const raw = crypto.hkdfSync('sha256', rootKeyBuf, saltBuf, Buffer.from(info, 'utf8'), 32);
  return Buffer.from(raw);
}

function normalizeAadMeta(input = {}) {
  const rev = Number(input?.revision);
  return {
    schemaVersion: Number(input?.schemaVersion) || 1,
    revision: Number.isInteger(rev) && rev >= 0 ? rev : 0,
    protectionMode: input?.protectionMode === 'passphrase' ? 'passphrase' : 'local-seal',
  };
}

function buildEnvelopeAad({ format, version, keyMode, kdf, info, saltB64, aadMeta }) {
  return Buffer.from(
    JSON.stringify({
      format,
      version,
      cipher: 'aes-256-gcm',
      keyMode,
      kdf: kdf
        ? {
            name: kdf.name,
            N: kdf.N,
            r: kdf.r,
            p: kdf.p,
            keyLen: kdf.keyLen,
          }
        : null,
      keyWrap: {
        alg: 'hkdf-sha256',
        info,
      },
      salt: saltB64,
      aadMeta,
    }),
    'utf8',
  );
}

/**
 * Encrypt JSON payload into an authenticated AES-256-GCM envelope with HKDF-SHA256
 * domain separation and full header AAD verification.
 */
export function encryptEnvelope(
  payloadObj,
  rootKeyBuf,
  {
    format = VAULT_FORMAT,
    info = HKDF_VAULT_INFO,
    keyMode = 'local-seal',
    saltBuf = null,
    kdf = null,
    aadMeta = {},
  } = {},
) {
  if (!Buffer.isBuffer(rootKeyBuf) || rootKeyBuf.length !== 32) {
    throw create2faError('TFA_INTERNAL', '无效的加密密钥长度', 500);
  }
  const normKeyMode = keyMode === 'passphrase' ? 'passphrase' : 'local-seal';
  const normKdf = normKeyMode === 'passphrase' ? normalizeKdfParams(kdf || DEFAULT_KDF_PARAMS) : null;
  const salt = Buffer.isBuffer(saltBuf) ? saltBuf : crypto.randomBytes(32);
  const saltB64 = salt.toString('base64');
  const iv = crypto.randomBytes(12);
  const cleanMeta = normalizeAadMeta({
    schemaVersion: payloadObj?.schemaVersion || 1,
    revision: payloadObj?.revision ?? aadMeta.revision ?? 0,
    protectionMode: normKeyMode,
  });

  const aad = buildEnvelopeAad({
    format,
    version: ENVELOPE_VERSION,
    keyMode: normKeyMode,
    kdf: normKdf,
    info,
    saltB64,
    aadMeta: cleanMeta,
  });
  const encKey = deriveSubkey(rootKeyBuf, salt, info);
  const plaintextBuf = Buffer.from(JSON.stringify(payloadObj), 'utf8');
  let encrypted;
  let tag;
  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', encKey, iv);
    cipher.setAAD(aad);
    encrypted = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
    tag = cipher.getAuthTag();
  } finally {
    plaintextBuf.fill(0);
    encKey.fill(0);
  }

  return {
    format,
    version: ENVELOPE_VERSION,
    cipher: 'aes-256-gcm',
    keyMode: normKeyMode,
    kdf: normKdf
      ? {
          name: normKdf.name,
          N: normKdf.N,
          r: normKdf.r,
          p: normKdf.p,
          keyLen: normKdf.keyLen,
        }
      : null,
    keyWrap: {
      alg: 'hkdf-sha256',
      info,
    },
    salt: saltB64,
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    aadMeta: cleanMeta,
    ciphertext: encrypted.toString('base64'),
    updatedAt: new Date().toISOString(),
  };
}

/**
 * Decrypt an authenticated AES-256-GCM envelope.
 */
export function decryptEnvelope(
  envelope,
  rootKeyBuf,
  { expectedFormat = VAULT_FORMAT, expectedInfo = HKDF_VAULT_INFO } = {},
) {
  if (!envelope || typeof envelope !== 'object') {
    throw create2faError('TFA_CORRUPT_VAULT', '加密文件格式无效', 400);
  }
  if (
    envelope.format !== expectedFormat
    || envelope.version !== ENVELOPE_VERSION
    || envelope.cipher !== 'aes-256-gcm'
    || envelope.keyWrap?.alg !== 'hkdf-sha256'
    || envelope.keyWrap?.info !== expectedInfo
  ) {
    throw create2faError('TFA_CORRUPT_VAULT', '加密文件格式或版本不受支持', 400);
  }
  if (!Buffer.isBuffer(rootKeyBuf) || rootKeyBuf.length !== 32) {
    throw create2faError('TFA_INTERNAL', '无效的解密密钥长度', 500);
  }

  const keyMode = envelope.keyMode === 'passphrase' ? 'passphrase' : 'local-seal';
  const normKdf = keyMode === 'passphrase' ? normalizeKdfParams(envelope.kdf) : null;
  const saltB64 = String(envelope.salt || '');
  const saltBuf = Buffer.from(saltB64, 'base64');
  const iv = Buffer.from(String(envelope.iv || ''), 'base64');
  const tag = Buffer.from(String(envelope.tag || ''), 'base64');
  const ciphertext = Buffer.from(String(envelope.ciphertext || ''), 'base64');
  if (!saltB64 || saltBuf.length < 16 || iv.length !== 12 || tag.length !== 16) {
    throw create2faError('TFA_CORRUPT_VAULT', '加密信封字段不完整', 400);
  }

  const cleanMeta = normalizeAadMeta({
    ...envelope.aadMeta,
    protectionMode: keyMode,
  });
  const aad = buildEnvelopeAad({
    format: expectedFormat,
    version: ENVELOPE_VERSION,
    keyMode,
    kdf: normKdf,
    info: expectedInfo,
    saltB64,
    aadMeta: cleanMeta,
  });
  const decKey = deriveSubkey(rootKeyBuf, saltBuf, expectedInfo);

  let plaintextBuf;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', decKey, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    plaintextBuf = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw create2faError('TFA_INVALID_PASSPHRASE', '加密口令错误或加密数据已被篡改', 401);
  } finally {
    decKey.fill(0);
  }

  try {
    return JSON.parse(plaintextBuf.toString('utf8'));
  } catch {
    throw create2faError('TFA_CORRUPT_VAULT', '解密后的内容格式损坏', 500);
  } finally {
    plaintextBuf.fill(0);
  }
}

export async function encryptPortableBackup(payloadObj, passphrase, kdfParams = DEFAULT_KDF_PARAMS) {
  validatePassphrase(passphrase);
  const saltBuf = crypto.randomBytes(32);
  const keyBuf = await deriveKeyFromPassphrase(passphrase, saltBuf, kdfParams);
  try {
    return encryptEnvelope(payloadObj, keyBuf, {
      format: BACKUP_FORMAT,
      info: HKDF_BACKUP_INFO,
      keyMode: 'passphrase',
      saltBuf,
      kdf: kdfParams,
    });
  } finally {
    keyBuf.fill(0);
  }
}

export async function decryptPortableBackup(envelope, passphrase) {
  if (!envelope || typeof envelope !== 'object' || envelope.format !== BACKUP_FORMAT) {
    throw create2faError('TFA_INVALID_BACKUP', '不是有效的 2FA 加密备份文件', 400);
  }
  validatePassphrase(passphrase);
  const saltBuf = Buffer.from(String(envelope.salt || ''), 'base64');
  if (saltBuf.length < 16) {
    throw create2faError('TFA_INVALID_BACKUP', '备份文件盐值无效', 400);
  }
  const keyBuf = await deriveKeyFromPassphrase(passphrase, saltBuf, envelope.kdf);
  try {
    return decryptEnvelope(envelope, keyBuf, {
      expectedFormat: BACKUP_FORMAT,
      expectedInfo: HKDF_BACKUP_INFO,
    });
  } finally {
    keyBuf.fill(0);
  }
}

export async function encryptCloudInnerEnvelope(payloadObj, passphrase, kdfParams = DEFAULT_KDF_PARAMS) {
  validatePassphrase(passphrase);
  const saltBuf = crypto.randomBytes(32);
  const keyBuf = await deriveKeyFromPassphrase(passphrase, saltBuf, kdfParams);
  try {
    return encryptEnvelope(payloadObj, keyBuf, {
      format: CLOUD_INNER_FORMAT,
      info: HKDF_CLOUD_INNER_INFO,
      keyMode: 'passphrase',
      saltBuf,
      kdf: kdfParams,
    });
  } finally {
    keyBuf.fill(0);
  }
}

export async function decryptCloudInnerEnvelope(envelope, passphrase) {
  if (!envelope || typeof envelope !== 'object' || envelope.format !== CLOUD_INNER_FORMAT) {
    throw create2faError('TFA_CORRUPT_CLOUD_SHARD', '远端双层加密 2FA 分片格式无效', 400);
  }
  validatePassphrase(passphrase);
  const saltBuf = Buffer.from(String(envelope.salt || ''), 'base64');
  if (saltBuf.length < 16) {
    throw create2faError('TFA_CORRUPT_CLOUD_SHARD', '远端双层加密分片盐值无效', 400);
  }
  const keyBuf = await deriveKeyFromPassphrase(passphrase, saltBuf, envelope.kdf);
  try {
    return decryptEnvelope(envelope, keyBuf, {
      expectedFormat: CLOUD_INNER_FORMAT,
      expectedInfo: HKDF_CLOUD_INNER_INFO,
    });
  } catch (err) {
    if (err.code === 'TFA_INVALID_PASSPHRASE') {
      throw create2faError('TFA_INVALID_SECONDARY_PASSPHRASE', '2FA 独立二次口令错误，无法解密云端分片', 401);
    }
    throw err;
  } finally {
    keyBuf.fill(0);
  }
}

export function sealCloudSecondaryPassphrase(passphrase, sealRootBuf) {
  validatePassphrase(passphrase);
  return encryptEnvelope({ passphrase }, sealRootBuf, {
    format: CLOUD_SECRET_SEAL_FORMAT,
    info: HKDF_CLOUD_SECRET_SEAL_INFO,
    keyMode: 'local-seal',
  });
}

export function unsealCloudSecondaryPassphrase(envelope, sealRootBuf) {
  const data = decryptEnvelope(envelope, sealRootBuf, {
    expectedFormat: CLOUD_SECRET_SEAL_FORMAT,
    expectedInfo: HKDF_CLOUD_SECRET_SEAL_INFO,
  });
  return typeof data?.passphrase === 'string' ? data.passphrase : '';
}

export function zeroBuffer(buf) {
  if (Buffer.isBuffer(buf)) {
    buf.fill(0);
  }
}
