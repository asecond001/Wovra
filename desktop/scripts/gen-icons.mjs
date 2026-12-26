#!/usr/bin/env node
/**
 * Generates offline Wovra desktop application icons with zero external packages:
 * - desktop/build/icon.png  (1024x1024 RGBA squircle with woven geometric "W" emblem)
 * - desktop/build/icon.ico  (Windows multi-size ICO embedding 256/48/32/16 PNGs)
 * - desktop/build/icon.icns (macOS iconset via sips + iconutil when on darwin)
 */
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BUILD_DIR = path.resolve(__dirname, "../build");
fs.mkdirSync(BUILD_DIR, { recursive: true });

// CRC32 table for valid PNG chunk encoding
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const stride = width * 4 + 1;
  const raw = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    raw[y * stride] = 0; // filter None
    rgba.copy(raw, y * stride + 1, y * width * 4, (y + 1) * width * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", idat),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function clamp(v, lo, hi) {
  return v < lo ? lo : v > hi ? hi : v;
}

function smoothstep(edge0, edge1, x) {
  const t = clamp((x - edge0) / (edge1 - edge0), 0, 1);
  return t * t * (3 - 2 * t);
}

/** Signed distance to a rounded rectangle centered at (0, 0) with half-extents (bx, by) and radius r. */
function sdRoundedBox(px, py, bx, by, r) {
  const qx = Math.abs(px) - bx + r;
  const qy = Math.abs(py) - by + r;
  const out = Math.hypot(Math.max(qx, 0), Math.max(qy, 0));
  const inside = Math.min(Math.max(qx, qy), 0);
  return out + inside - r;
}

/** Distance from point (px, py) to line segment (ax, ay)-(bx, by). */
function distSegment(px, py, ax, ay, bx, by) {
  const pax = px - ax;
  const pay = py - ay;
  const bax = bx - ax;
  const bay = by - ay;
  const h = clamp((pax * bax + pay * bay) / (bax * bax + bay * bay), 0, 1);
  return Math.hypot(pax - bax * h, pay - bay * h);
}

/** Renders the Wovra icon at any square resolution with crisp anti-aliased SDF shading. */
function renderIconRgba(size) {
  const buf = Buffer.alloc(size * size * 4);
  const aa = 1.6 / size;

  // Woven geometric "W" four strokes in normalized [-1, 1] coordinates
  const strokes = [
    [-0.56, -0.34, -0.30, 0.42],
    [-0.30, 0.42, 0.0, -0.14],
    [0.0, -0.14, 0.30, 0.42],
    [0.30, 0.42, 0.56, -0.34],
  ];
  const accentStroke = [-0.46, -0.02, 0.46, -0.02];

  for (let y = 0; y < size; y++) {
    const ny = ((y + 0.5) / size) * 2 - 1;
    for (let x = 0; x < size; x++) {
      const nx = ((x + 0.5) / size) * 2 - 1;
      const dBox = sdRoundedBox(nx, ny, 0.88, 0.88, 0.24);
      const mask = 1 - smoothstep(-aa, aa, dBox);
      if (mask <= 0) continue;

      // Deep indigo-to-slate gradient background with soft top radial glow
      const t = clamp((nx * 0.35 + ny * 0.65 + 1) * 0.5, 0, 1);
      const glow = Math.exp(-((nx + 0.15) ** 2 + (ny + 0.45) ** 2) * 1.8) * 0.26;
      let r = 14 + t * 14 + glow * 72;
      let g = 24 + t * 22 + glow * 128;
      let b = 46 + t * 38 + glow * 210;

      // Subtle luminous inner border
      const rim = smoothstep(-0.045, -0.022, dBox) * (1 - smoothstep(-0.022, 0.0, dBox));
      r += rim * 70;
      g += rim * 120;
      b += rim * 200;

      // Subtle woven horizontal accent thread behind the W
      const dAcc = distSegment(nx, ny, ...accentStroke) - 0.032;
      const accAlpha = (1 - smoothstep(-aa, aa, dAcc)) * 0.32;
      r = r * (1 - accAlpha) + 88 * accAlpha;
      g = g * (1 - accAlpha) + 196 * accAlpha;
      b = b * (1 - accAlpha) + 255 * accAlpha;

      // Primary geometric "W" glyph with soft drop glow
      let dW = Infinity;
      for (const s of strokes) {
        const d = distSegment(nx, ny, s[0], s[1], s[2], s[3]) - 0.088;
        if (d < dW) dW = d;
      }
      const wGlow = Math.exp(-Math.max(dW, 0) * 12) * 0.35;
      r += wGlow * 60;
      g += wGlow * 145;
      b += wGlow * 255;

      const wAlpha = 1 - smoothstep(-aa, aa, dW);
      if (wAlpha > 0) {
        const gt = clamp((ny + 0.4) / 0.85, 0, 1);
        const wr = 240 - gt * 56;
        const wg = 248 - gt * 26;
        const wb = 255;
        r = r * (1 - wAlpha) + wr * wAlpha;
        g = g * (1 - wAlpha) + wg * wAlpha;
        b = b * (1 - wAlpha) + wb * wAlpha;
      }

      const idx = (y * size + x) * 4;
      buf[idx] = clamp(Math.round(r), 0, 255);
      buf[idx + 1] = clamp(Math.round(g), 0, 255);
      buf[idx + 2] = clamp(Math.round(b), 0, 255);
      buf[idx + 3] = clamp(Math.round(mask * 255), 0, 255);
    }
  }
  return buf;
}

/** Packs PNG images into a standard Windows multi-size .ico container. */
function buildIco(entries) {
  const count = entries.length;
  const header = Buffer.alloc(6 + count * 16);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // type = icon
  header.writeUInt16LE(count, 4);

  let offset = header.length;
  for (let i = 0; i < count; i++) {
    const { size, png } = entries[i];
    const base = 6 + i * 16;
    header[base] = size >= 256 ? 0 : size;
    header[base + 1] = size >= 256 ? 0 : size;
    header[base + 2] = 0; // palette
    header[base + 3] = 0; // reserved
    header.writeUInt16LE(1, base + 4); // color planes
    header.writeUInt16LE(32, base + 6); // bpp
    header.writeUInt32LE(png.length, base + 8);
    header.writeUInt32LE(offset, base + 12);
    offset += png.length;
  }
  return Buffer.concat([header, ...entries.map((e) => e.png)]);
}

const png1024 = encodePng(1024, 1024, renderIconRgba(1024));
const pngPath = path.join(BUILD_DIR, "icon.png");
fs.writeFileSync(pngPath, png1024);

const icoSizes = [16, 32, 48, 256];
const icoEntries = icoSizes.map((size) => ({
  size,
  png: encodePng(size, size, renderIconRgba(size)),
}));
const icoPath = path.join(BUILD_DIR, "icon.ico");
fs.writeFileSync(icoPath, buildIco(icoEntries));

if (process.platform === "darwin") {
  const iconsetDir = path.join(BUILD_DIR, "Wovra.iconset");
  fs.rmSync(iconsetDir, { recursive: true, force: true });
  fs.mkdirSync(iconsetDir, { recursive: true });
  const macEntries = [
    ["icon_16x16.png", 16],
    ["icon_16x16@2x.png", 32],
    ["icon_32x32.png", 32],
    ["icon_32x32@2x.png", 64],
    ["icon_128x128.png", 128],
    ["icon_128x128@2x.png", 256],
    ["icon_256x256.png", 256],
    ["icon_256x256@2x.png", 512],
    ["icon_512x512.png", 512],
    ["icon_512x512@2x.png", 1024],
  ];
  for (const [name, sz] of macEntries) {
    const out = path.join(iconsetDir, name);
    if (sz === 1024) {
      fs.writeFileSync(out, png1024);
    } else {
      execFileSync("sips", ["-z", String(sz), String(sz), pngPath, "--out", out], {
        stdio: "ignore",
      });
    }
  }
  const icnsPath = path.join(BUILD_DIR, "icon.icns");
  execFileSync("iconutil", ["-c", "icns", iconsetDir, "-o", icnsPath], { stdio: "inherit" });
  fs.rmSync(iconsetDir, { recursive: true, force: true });
  console.log(`Generated ${pngPath}, ${icoPath}, and ${icnsPath}`);
} else {
  console.log(`Generated ${pngPath} and ${icoPath}`);
}
