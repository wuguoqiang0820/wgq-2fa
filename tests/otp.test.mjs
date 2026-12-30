import assert from 'node:assert/strict';
import test from 'node:test';
import {
  base32Decode,
  base32Encode,
  buildOtpAuthUri,
  generateCodeForEntry,
  generateHotp,
  generateTotp,
  normalizeBase32Secret,
  parseBatchImportText,
  parseGoogleMigrationUri,
  parseOtpAuthUri,
  verifyEntryCode,
} from '../lib/otp.js';

// RFC 4226 Appendix D test secret: ASCII "12345678901234567890"
const RFC4226_SECRET = Buffer.from('12345678901234567890', 'ascii');
const RFC4226_BASE32 = base32Encode(RFC4226_SECRET);

// RFC 6238 Appendix B test secrets
const RFC6238_SHA1 = Buffer.from('12345678901234567890', 'ascii');
const RFC6238_SHA256 = Buffer.from('12345678901234567890123456789012', 'ascii');
const RFC6238_SHA512 = Buffer.from('1234567890123456789012345678901234567890123456789012345678901234', 'ascii');

test('Base32 encode/decode round-trips and normalizes spaces, dashes, case, and padding', () => {
  assert.equal(RFC4226_BASE32, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  const norm = normalizeBase32Secret('  gezd-gnbv gy3t qojq gezd gnbv gy3t qojq==== ');
  assert.equal(norm, RFC4226_BASE32);
  assert.deepEqual(base32Decode(norm), RFC4226_SECRET);

  assert.throws(() => normalizeBase32Secret(''), /不能为空/);
  assert.throws(() => normalizeBase32Secret('INVALID0189!'), /非法 Base32 字符/);
  assert.throws(() => normalizeBase32Secret('ABC'), /长度无效/);
});

test('HOTP matches all RFC 4226 Appendix D test vectors (counters 0..9)', () => {
  const expected = [
    '755224',
    '287082',
    '359152',
    '969429',
    '338314',
    '254676',
    '287922',
    '162583',
    '399871',
    '520489',
  ];
  for (let counter = 0; counter < expected.length; counter += 1) {
    assert.equal(generateHotp(RFC4226_BASE32, counter, { digits: 6, algorithm: 'SHA1' }), expected[counter]);
  }
});

test('TOTP matches all RFC 6238 Appendix B test vectors (SHA1, SHA256, SHA512)', () => {
  const vectors = [
    { sec: 59, sha1: '94287082', sha256: '46119246', sha512: '90693936' },
    { sec: 1111111109, sha1: '07081804', sha256: '68084774', sha512: '25091201' },
    { sec: 1111111111, sha1: '14050471', sha256: '67062674', sha512: '99943326' },
    { sec: 1234567890, sha1: '89005924', sha256: '91819424', sha512: '93441116' },
    { sec: 2000000000, sha1: '69279037', sha256: '90698825', sha512: '38618901' },
    { sec: 20000000000, sha1: '65353130', sha256: '77737706', sha512: '47863826' },
  ];

  for (const v of vectors) {
    const timeMs = v.sec * 1000;
    assert.equal(generateTotp(RFC6238_SHA1, { timeMs, period: 30, digits: 8, algorithm: 'SHA1' }).code, v.sha1);
    assert.equal(generateTotp(RFC6238_SHA256, { timeMs, period: 30, digits: 8, algorithm: 'SHA256' }).code, v.sha256);
    assert.equal(generateTotp(RFC6238_SHA512, { timeMs, period: 30, digits: 8, algorithm: 'SHA512' }).code, v.sha512);
  }
});

test('Steam Guard generates valid 5-character codes from Steam alphabet with countdown metadata', () => {
  const res = generateTotp(RFC4226_BASE32, { type: 'steam', timeMs: 1700000010000 });
  assert.equal(res.code.length, 5);
  assert.equal(res.nextCode.length, 5);
  assert.match(res.code, /^[23456789BCDFGHJKMNPQRTVWXY]{5}$/);
  assert.equal(res.period, 30);
  assert.ok(res.remainingSeconds >= 1 && res.remainingSeconds <= 30);
});

test('verifyEntryCode validates current and ±1 skewed TOTP windows and rejects wrong codes', () => {
  const entry = {
    type: 'totp',
    secret: RFC4226_BASE32,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
  };
  const nowMs = 1700000010000;
  const cur = generateCodeForEntry(entry, nowMs);
  const prev = generateCodeForEntry(entry, nowMs - 30000);
  const far = generateCodeForEntry(entry, nowMs - 120000);

  assert.deepEqual(verifyEntryCode(entry, `${cur.code.slice(0, 3)} ${cur.code.slice(3)}`, { timeMs: nowMs }), { valid: true, delta: 0 });
  assert.deepEqual(verifyEntryCode(entry, prev.code, { timeMs: nowMs, window: 1 }), { valid: true, delta: -1 });
  assert.deepEqual(verifyEntryCode(entry, far.code, { timeMs: nowMs, window: 1 }), { valid: false, delta: null });
  assert.deepEqual(verifyEntryCode(entry, '000000', { timeMs: nowMs, window: 0 }), { valid: false, delta: null });
});

test('otpauth:// parse and build round-trip for TOTP, HOTP, and Steam', () => {
  const totpUri = `otpauth://totp/GitHub:alice%40example.com?secret=${RFC4226_BASE32}&issuer=GitHub&algorithm=SHA256&digits=8&period=60`;
  const parsedTotp = parseOtpAuthUri(totpUri);
  assert.equal(parsedTotp.type, 'totp');
  assert.equal(parsedTotp.issuer, 'GitHub');
  assert.equal(parsedTotp.account, 'alice@example.com');
  assert.equal(parsedTotp.algorithm, 'SHA256');
  assert.equal(parsedTotp.digits, 8);
  assert.equal(parsedTotp.period, 60);

  const rebuilt = buildOtpAuthUri(parsedTotp);
  const reparsed = parseOtpAuthUri(rebuilt);
  assert.deepEqual(reparsed, parsedTotp);

  const hotpUri = `otpauth://hotp/CorpVPN:bob?secret=${RFC4226_BASE32}&issuer=CorpVPN&counter=42`;
  const parsedHotp = parseOtpAuthUri(hotpUri);
  assert.equal(parsedHotp.type, 'hotp');
  assert.equal(parsedHotp.counter, 42);

  const steamUri = `otpauth://totp/Steam:gamer1?secret=${RFC4226_BASE32}&issuer=Steam&encoder=steam`;
  const parsedSteam = parseOtpAuthUri(steamUri);
  assert.equal(parsedSteam.type, 'steam');
  assert.equal(parsedSteam.digits, 5);
});

// Helper to build a genuine Google Authenticator MigrationPayload protobuf message
function encodeVarint(num) {
  let n = BigInt(num);
  const out = [];
  do {
    let b = Number(n & 0x7fn);
    n >>= 7n;
    if (n > 0n) b |= 0x80;
    out.push(b);
  } while (n > 0n);
  return Buffer.from(out);
}

function encodeBytesField(fieldNum, buf) {
  const tag = encodeVarint((fieldNum << 3) | 2);
  const len = encodeVarint(buf.length);
  return Buffer.concat([tag, len, buf]);
}

function encodeVarintField(fieldNum, val) {
  const tag = encodeVarint((fieldNum << 3) | 0);
  return Buffer.concat([tag, encodeVarint(val)]);
}

test('Google Authenticator otpauth-migration:// protobuf batch decoder parses TOTP & HOTP entries', () => {
  const item1 = Buffer.concat([
    encodeBytesField(1, RFC4226_SECRET),
    encodeBytesField(2, Buffer.from('Cloudflare:ops@corp.io', 'utf8')),
    encodeBytesField(3, Buffer.from('Cloudflare', 'utf8')),
    encodeVarintField(4, 1), // SHA1
    encodeVarintField(5, 1), // 6 digits
    encodeVarintField(6, 2), // TOTP
  ]);
  const item2 = Buffer.concat([
    encodeBytesField(1, Buffer.from('SECONDSECRETKEY12345', 'ascii')),
    encodeBytesField(2, Buffer.from('legacy-token', 'utf8')),
    encodeBytesField(3, Buffer.from('InternalSSO', 'utf8')),
    encodeVarintField(4, 2), // SHA256
    encodeVarintField(5, 2), // 8 digits
    encodeVarintField(6, 1), // HOTP
    encodeVarintField(7, 7), // counter = 7
  ]);

  const payload = Buffer.concat([
    encodeBytesField(1, item1),
    encodeBytesField(1, item2),
    encodeVarintField(2, 1), // version = 1
  ]);
  const uri = `otpauth-migration://offline?data=${encodeURIComponent(payload.toString('base64'))}`;

  const decoded = parseGoogleMigrationUri(uri);
  assert.equal(decoded.length, 2);
  assert.equal(decoded[0].issuer, 'Cloudflare');
  assert.equal(decoded[0].account, 'ops@corp.io');
  assert.equal(decoded[0].secret, RFC4226_BASE32);
  assert.equal(decoded[0].type, 'totp');
  assert.equal(decoded[0].digits, 6);

  assert.equal(decoded[1].issuer, 'InternalSSO');
  assert.equal(decoded[1].account, 'legacy-token');
  assert.equal(decoded[1].type, 'hotp');
  assert.equal(decoded[1].algorithm, 'SHA256');
  assert.equal(decoded[1].digits, 8);
  assert.equal(decoded[1].counter, 7);

  // Also verify mixed batch text with comments + bad lines + malformed % escape + truncated protobuf
  const batch = parseBatchImportText([
    '# My exported tokens',
    uri,
    `otpauth://totp/GitLab:dev?secret=${RFC4226_BASE32}&issuer=GitLab`,
    `otpauth://totp/100%BadEscape:dev?secret=${RFC4226_BASE32}`,
    'otpauth-migration://offline?data=Cg8K',
    'not-a-valid-uri',
  ].join('\n'));
  assert.equal(batch.entries.length, 3);
  assert.equal(batch.errors.length, 3);
});
