import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { API_PREFIX, create2faApiHandler } from '../lib/api-router.js';
import { decodeQrFromPixels } from '../lib/qr-decode.js';
import { TotpVaultSessionManager } from '../lib/session-manager.js';

const FAST_KDF = { name: 'scrypt', N: 1024, r: 8, p: 1, keyLen: 32 };

// Real QR code module matrices (Error Correction M)
const TOTP_QR = {
  text: 'otpauth://totp/GitHub:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub',
  size: 41,
  hex: 'fece0fad3fc153e085506ea33d608bb742c36175dbab6aa2b2ec12d2580107faaaaaaafe006173f3009fdfd0874b9cc6983bdec6f388653b5b8bf464e3be6c4d1b0e1764e2e03dd9da7eeed6e43bd7961df653a6247485a4e82bc52725c29a3c12f73872b9d1e2718b5c8b49e17edab8209f8f9d61e183689279d797c2095075f401b09c55fd9e550c4d561cff1216c42355a43555cb594d3a675abaa5a2fdcb3bc5bd1dfb11eee2fa806bacf5c73fbd2153ab1055063b912bafad6cefddd5c15bca3ee962c8e76f0477872451fea081c19c00',
};

const MIG_QR = {
  text: 'otpauth-migration://offline?data=CkAKFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEhZDbG91ZGZsYXJlOm9wc0Bjb3JwLmlvGgpDbG91ZGZsYXJlIAEoATACCiwKFEFCQ0RFRkdISUowMTIzNDU2Nzg5Eglhd3MtYWRtaW4aA0FXUyACKAIwAhAB',
  size: 57,
  hex: 'feed91b7cf7b3fc1368c14411e906e8fa4878d93cbb759815df4fa25dbaffc0ff437d2ec15793d11297107faaaaaaaaaaafe01bc8944f903008be77f7edf3dfc94dc30ff0dbad57c939f8d0ef112c292eb4b5276f0973b4c19cb50c250a73ce7761e6d59bee0111521646d99113a1662f1a21fd21e369c6cb75e418cff6df2d7c4ea7dd2901d5dc20399cbb8f7c00c27d22f6bd9e17d4a4d6e96c76fae592c7a616069ed1b09239a4d3531922da077f92e94bcb8abfd6536d9b3e1393f96b9be591001dc734cb1b4ad8a4ebb86cac947aeed1f5b6450be16f5fdbc97f43a4d0c344b8b229e037ccec968e2703a5cba4dd22928ee7bf80565d426b5c05b3de5378f7c52113ac486d907dd85369728823ef432a39dc750ea09c8b101072222853ab69a2c2fc2fdede9ebbabbcab6e3aa5d6315531c480a03b9c426e9a64a41d0cac865388f8ad7a7929c5e45ef091165f1524599f8c732027d84fed80efb006eb6f1c1fec5ffb9e87aa8322bd0464e844247312baf1cfbef40df95d33574e61a22dee83878233d70b104e64ea3744590febed9abfc0a1680',
};

const NON_2FA_QR = {
  text: 'https://example.com/not-a-2fa-qr',
  size: 29,
  hex: 'fed71bfc1467106e8c22bb7596e5dba4292ec122d907faaaafe01f3e00b705625fe279dc7bad300c90d1571ca2b70602814d1e5f16f4f63a519222731dd289954ba8cbda283a0eab446ae6fe0068547ffa2aeb505ad119ba31cfb5d50e866ead044b049317afed11a100',
};

/**
 * Render a packed QR module matrix into a grayscale luma buffer
 * with configurable scale, quiet zone margin, foreground/background levels (supports dark-mode & low-contrast).
 */
function renderFixtureLuma(fixture, { scale = 4, margin = 4, darkVal = 0, lightVal = 255 } = {}) {
  const bytes = Buffer.from(fixture.hex, 'hex');
  const totalModules = fixture.size + margin * 2;
  const width = totalModules * scale;
  const height = totalModules * scale;
  const luma = new Uint8Array(width * height);
  luma.fill(lightVal);

  for (let y = 0; y < fixture.size; y += 1) {
    for (let x = 0; x < fixture.size; x += 1) {
      const bitIdx = y * fixture.size + x;
      const isDark = Boolean((bytes[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1);
      if (!isDark) continue;
      const px0 = (x + margin) * scale;
      const py0 = (y + margin) * scale;
      for (let dy = 0; dy < scale; dy += 1) {
        const rowOffset = (py0 + dy) * width + px0;
        for (let dx = 0; dx < scale; dx += 1) {
          luma[rowOffset + dx] = darkVal;
        }
      }
    }
  }
  return { width, height, luma, lumaBase64: Buffer.from(luma).toString('base64') };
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
  await handler(req, res, { id: 'qr-test-peer' });
  return { status: statusCode, raw: rawBody, json: rawBody ? JSON.parse(rawBody) : null };
}

test('decodeQrFromPixels decodes normal, dark-mode inverted, and low-contrast 2FA QR codes', () => {
  const normal = renderFixtureLuma(TOTP_QR, { scale: 4, margin: 4 });
  assert.equal(decodeQrFromPixels(normal)?.data, TOTP_QR.text);

  // Dark-mode inverted QR (light modules on dark background)
  const inverted = renderFixtureLuma(TOTP_QR, { scale: 4, margin: 4, darkVal: 240, lightVal: 18 });
  assert.equal(decodeQrFromPixels(inverted)?.data, TOTP_QR.text);

  // Low-contrast photo simulation (exercises contrast stretch fallback)
  const lowContrast = renderFixtureLuma(TOTP_QR, { scale: 4, margin: 4, darkVal: 110, lightVal: 165 });
  assert.equal(decodeQrFromPixels(lowContrast)?.data, TOTP_QR.text);

  // Dense Google Authenticator migration QR (57x57 modules)
  const migration = renderFixtureLuma(MIG_QR, { scale: 3, margin: 4 });
  assert.equal(decodeQrFromPixels(migration)?.data, MIG_QR.text);

  // Blank white image returns null cleanly
  const blank = { width: 120, height: 120, luma: new Uint8Array(120 * 120).fill(255) };
  assert.equal(decodeQrFromPixels(blank), null);
});

test('POST /2fa/api/qr/decode decodes TOTP & Google Migration QR codes and rejects non-2FA or blank images', async () => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wgq-2fa-qr-api-'));
  const mgr = new TotpVaultSessionManager({ dataDir, kdfParams: FAST_KDF });
  const handler = create2faApiHandler({}, mgr);

  try {
    // 1. Standard otpauth:// TOTP QR image
    const totpImg = renderFixtureLuma(TOTP_QR, { scale: 4, margin: 4 });
    const res1 = await invoke(handler, 'POST', '/qr/decode', {
      width: totpImg.width,
      height: totpImg.height,
      lumaBase64: totpImg.lumaBase64,
    });
    assert.equal(res1.status, 200);
    assert.equal(res1.json.rawText, TOTP_QR.text);
    assert.equal(res1.json.count, 1);
    assert.equal(res1.json.entries[0].issuer, 'GitHub');
    assert.equal(res1.json.entries[0].account, 'alice@example.com');
    assert.equal(res1.json.entries[0].secret, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');

    // 2. Google Authenticator migration QR image (2 accounts)
    const migImg = renderFixtureLuma(MIG_QR, { scale: 3, margin: 4 });
    const res2 = await invoke(handler, 'POST', '/qr/decode', {
      width: migImg.width,
      height: migImg.height,
      lumaBase64: migImg.lumaBase64,
    });
    assert.equal(res2.status, 200);
    assert.equal(res2.json.count, 2);
    assert.equal(res2.json.entries[0].issuer, 'Cloudflare');
    assert.equal(res2.json.entries[1].issuer, 'AWS');
    assert.equal(res2.json.entries[1].algorithm, 'SHA256');
    assert.equal(res2.json.entries[1].digits, 8);
    assert.equal(res2.json.preview.summary.totalParsed, 2);

    // 3. Non-2FA QR code returns 422 TFA_QR_NOT_2FA
    const non2faImg = renderFixtureLuma(NON_2FA_QR, { scale: 4, margin: 4 });
    const res3 = await invoke(handler, 'POST', '/qr/decode', {
      width: non2faImg.width,
      height: non2faImg.height,
      lumaBase64: non2faImg.lumaBase64,
    });
    assert.equal(res3.status, 422);
    assert.equal(res3.json.code, 'TFA_QR_NOT_2FA');

    // 4. Blank image returns 422 TFA_QR_NOT_FOUND
    const blank = Buffer.alloc(100 * 100, 255).toString('base64');
    const res4 = await invoke(handler, 'POST', '/qr/decode', {
      width: 100,
      height: 100,
      lumaBase64: blank,
    });
    assert.equal(res4.status, 422);
    assert.equal(res4.json.code, 'TFA_QR_NOT_FOUND');
  } finally {
    mgr.dispose();
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
