import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import {
  BACKUP_FORMAT,
  HKDF_VAULT_INFO,
  VAULT_FORMAT,
  decryptEnvelope,
  decryptPortableBackup,
  deriveKeyFromPassphrase,
  encryptEnvelope,
  encryptPortableBackup,
  generateStrongPassphrase,
  validatePassphrase,
  zeroBuffer,
} from '../lib/crypto.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

test('encryptEnvelope / decryptEnvelope round-trips for local-seal and passphrase modes and blocks tampering', async () => {
  const payload = { schemaVersion: 1, revision: 3, entries: [{ id: 'a', secret: 'JBSWY3DPEHPK3PXP' }] };
  const key = crypto.randomBytes(32);

  const env = encryptEnvelope(payload, key, {
    format: VAULT_FORMAT,
    info: HKDF_VAULT_INFO,
    keyMode: 'local-seal',
  });
  assert.equal(env.cipher, 'aes-256-gcm');
  assert.ok(!JSON.stringify(env).includes('JBSWY3DPEHPK3PXP'));

  const decrypted = decryptEnvelope(env, key);
  assert.deepEqual(decrypted, payload);

  // Tamper AAD revision -> must fail authentication
  const tamperedAad = structuredClone(env);
  tamperedAad.aadMeta.revision = 999;
  assert.throws(() => decryptEnvelope(tamperedAad, key), /篡改|口令错误/);

  // Tamper ciphertext -> must fail authentication
  const tamperedCipher = structuredClone(env);
  const bytes = Buffer.from(tamperedCipher.ciphertext, 'base64');
  bytes[0] ^= 0xff;
  tamperedCipher.ciphertext = bytes.toString('base64');
  assert.throws(() => decryptEnvelope(tamperedCipher, key), /篡改|口令错误/);

  // Passphrase mode via scrypt
  const salt = crypto.randomBytes(32);
  const derived = await deriveKeyFromPassphrase('StrongPass#2026', salt, FAST_KDF);
  const envPass = encryptEnvelope(payload, derived, {
    keyMode: 'passphrase',
    saltBuf: salt,
    kdf: FAST_KDF,
  });
  assert.deepEqual(decryptEnvelope(envPass, derived), payload);

  const wrongKey = await deriveKeyFromPassphrase('WrongPass#2026', salt, FAST_KDF);
  assert.throws(() => decryptEnvelope(envPass, wrongKey), /口令错误/);

  zeroBuffer(derived);
  assert.ok(derived.every((b) => b === 0));
});

test('portable encrypted backup encrypts/decrypts and enforces format separation', async () => {
  const pass = generateStrongPassphrase();
  assert.match(pass, /^[A-Za-z0-9]{6}-[A-Za-z0-9]{6}-[A-Za-z0-9]{6}-[A-Za-z0-9]{6}$/);
  assert.throws(() => validatePassphrase('short'), /至少为 8 位/);

  const backupPayload = { schemaVersion: 1, entries: [{ issuer: 'GitHub', secret: 'JBSWY3DPEHPK3PXP' }] };
  const envelope = await encryptPortableBackup(backupPayload, pass, FAST_KDF);
  assert.equal(envelope.format, BACKUP_FORMAT);
  assert.ok(!JSON.stringify(envelope).includes('JBSWY3DPEHPK3PXP'));

  const restored = await decryptPortableBackup(envelope, pass);
  assert.deepEqual(restored, backupPayload);

  await assert.rejects(() => decryptPortableBackup(envelope, 'DifferentPass#999'), /口令错误/);

  // Vault envelope must NOT be accepted as portable backup
  const fakeVault = encryptEnvelope(backupPayload, crypto.randomBytes(32));
  await assert.rejects(() => decryptPortableBackup(fakeVault, pass), /不是有效的 2FA 加密备份/);
});
