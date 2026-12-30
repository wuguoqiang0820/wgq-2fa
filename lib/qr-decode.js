/**
 * Zero-dependency QR code decoder backed by vendored Apache-2.0 jsQR (`lib/vendor/jsqr.cjs`).
 * Lazy-loaded on first decode call so plugin startup incurs zero cost.
 */
import { createRequire } from 'node:module';
import { create2faError } from './crypto.js';

const MAX_DIMENSION = 2400;
const MAX_PIXELS = 4_000_000;

let cachedJsQr = null;

function getJsQr() {
  if (!cachedJsQr) {
    const require = createRequire(import.meta.url);
    cachedJsQr = require('./vendor/jsqr.cjs');
  }
  return cachedJsQr;
}

function validateDimensions(width, height) {
  const w = Number(width);
  const h = Number(height);
  if (!Number.isInteger(w) || !Number.isInteger(h) || w < 16 || h < 16) {
    throw create2faError('TFA_INVALID_IMAGE', '图片尺寸无效或过小（至少 16×16 像素）', 400);
  }
  if (w > MAX_DIMENSION || h > MAX_DIMENSION || w * h > MAX_PIXELS) {
    throw create2faError('TFA_IMAGE_TOO_LARGE', '图片像素超出限制（请缩小至 2000×2000 以内）', 413);
  }
  return { width: w, height: h };
}

function expandLumaToRgba(lumaBuf, pixelCount) {
  const rgba = new Uint8ClampedArray(pixelCount * 4);
  for (let i = 0; i < pixelCount; i += 1) {
    const v = lumaBuf[i];
    const base = i * 4;
    rgba[base] = v;
    rgba[base + 1] = v;
    rgba[base + 2] = v;
    rgba[base + 3] = 255;
  }
  return rgba;
}

function contrastStretchRgba(rgba, pixelCount) {
  let min = 255;
  let max = 0;
  for (let i = 0; i < pixelCount; i += 1) {
    const v = rgba[i * 4];
    if (v < min) min = v;
    if (v > max) max = v;
  }
  if (max - min < 16 || (min <= 12 && max >= 243)) return null;
  const out = new Uint8ClampedArray(pixelCount * 4);
  const scale = 255 / (max - min);
  for (let i = 0; i < pixelCount; i += 1) {
    const base = i * 4;
    const v = Math.max(0, Math.min(255, Math.round((rgba[base] - min) * scale)));
    out[base] = v;
    out[base + 1] = v;
    out[base + 2] = v;
    out[base + 3] = 255;
  }
  return out;
}

/**
 * Decode a QR code from either 1-byte grayscale luma (`luma` / `lumaBase64`)
 * or 4-byte RGBA pixel data (`rgba` / `rgbaBase64`).
 */
export function decodeQrFromPixels({ width, height, luma, lumaBase64, rgba, rgbaBase64 } = {}) {
  const dims = validateDimensions(width, height);
  const pixelCount = dims.width * dims.height;

  let rgbaArr;
  if (rgba instanceof Uint8ClampedArray || Buffer.isBuffer(rgba)) {
    if (rgba.length !== pixelCount * 4) {
      throw create2faError('TFA_INVALID_IMAGE', 'RGBA 像素长度与图片尺寸不匹配', 400);
    }
    rgbaArr = rgba instanceof Uint8ClampedArray
      ? rgba
      : new Uint8ClampedArray(rgba.buffer, rgba.byteOffset, rgba.byteLength);
  } else if (typeof rgbaBase64 === 'string' && rgbaBase64) {
    const buf = Buffer.from(rgbaBase64, 'base64');
    if (buf.length !== pixelCount * 4) {
      throw create2faError('TFA_INVALID_IMAGE', 'RGBA Base64 长度与图片尺寸不匹配', 400);
    }
    rgbaArr = new Uint8ClampedArray(buf.buffer, buf.byteOffset, buf.byteLength);
  } else {
    let lumaBuf = null;
    if (Buffer.isBuffer(luma) || luma instanceof Uint8Array) {
      lumaBuf = luma;
    } else if (typeof lumaBase64 === 'string' && lumaBase64) {
      lumaBuf = Buffer.from(lumaBase64, 'base64');
    }
    if (!lumaBuf || lumaBuf.length !== pixelCount) {
      throw create2faError('TFA_INVALID_IMAGE', '灰度像素数据缺失或与图片尺寸不匹配', 400);
    }
    rgbaArr = expandLumaToRgba(lumaBuf, pixelCount);
  }

  const jsQR = getJsQr();
  let found = jsQR(rgbaArr, dims.width, dims.height, { inversionAttempts: 'attemptBoth' });
  if (!found || !found.data) {
    // Fallback: contrast-stretch for low-contrast screenshots or photos of screens
    const stretched = contrastStretchRgba(rgbaArr, pixelCount);
    if (stretched) {
      found = jsQR(stretched, dims.width, dims.height, { inversionAttempts: 'attemptBoth' });
    }
  }

  if (!found || !found.data) {
    return null;
  }

  return {
    data: String(found.data),
    version: found.version || null,
  };
}
