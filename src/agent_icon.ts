/**
 * AG-CR-119: the controlling agent's own icon on the bot cursor badge and the hand-over banner.
 *
 * Until provider brand guidelines are checked and Kai decides which marks may be bundled, every agent gets a
 * monogram (its initials in a circle, colour derived from its name). An operator may supply one local PNG
 * (--agent-icon / BCM_AGENT_ICON) for an in-house agent. The PNG is validated (PNG only, <= 256 KiB,
 * <= 512 x 512, CRC-checked, fully decoded here) and its SHA-256 is recorded; optionally it must match
 * BCM_AGENT_ICON_SHA256. Any failure falls back to the monogram.
 *
 * The icon is painted into a <canvas> that lives inside a closed shadow root created by the companion's own
 * overlay script. No image URL, data URI or <img> is ever placed in the page, so the page makes no request
 * for it and cannot read or swap it. Nothing is fetched over the network.
 */
import fs from "node:fs";
import zlib from "node:zlib";
import crypto from "node:crypto";

export const MAX_AGENT_ICON_BYTES = 256 * 1024;
export const MAX_AGENT_ICON_EDGE = 512;
/** Longest side of the decoded pixels shipped to the page (the badge draws it at 14 px). */
export const AGENT_ICON_RENDER_EDGE = 64;

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

export interface decoded_png {
  width: number;
  height: number;
  /** RGBA, 8 bits per channel, row-major. */
  rgba: Buffer;
}

export type agent_icon_override =
  | { state: "none" }
  | { state: "rejected"; reason: string }
  | { state: "loaded"; width: number; height: number; rgba_base64: string; sha256: string };

export type agent_icon =
  | { kind: "monogram"; label: string; initials: string; color: string }
  | { kind: "png"; label: string; width: number; height: number; rgba_base64: string; sha256: string };

function paeth(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  return pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
}

/**
 * Decode a non-interlaced, 8-bit PNG (greyscale, RGB, palette, greyscale+alpha, RGBA) to RGBA.
 * Throws on anything malformed, oversized, interlaced, animated or of another bit depth.
 */
export function decode_png(buf: Buffer): decoded_png {
  if (buf.length > MAX_AGENT_ICON_BYTES) throw new Error("icon file is larger than 256 KiB");
  if (buf.length < 8 + 25 || !buf.subarray(0, 8).equals(PNG_SIGNATURE)) throw new Error("icon file is not a PNG");
  let offset = 8;
  let width = 0;
  let height = 0;
  let color_type = -1;
  let palette: Buffer | undefined;
  let transparency: Buffer | undefined;
  const idat: Buffer[] = [];
  let seen_ihdr = false;
  let seen_iend = false;
  while (offset + 12 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    if (length > MAX_AGENT_ICON_BYTES || offset + 12 + length > buf.length) throw new Error("PNG chunk is truncated");
    const type = buf.toString("latin1", offset + 4, offset + 8);
    const data = buf.subarray(offset + 8, offset + 8 + length);
    const crc = buf.readUInt32BE(offset + 8 + length);
    if ((zlib.crc32(buf.subarray(offset + 4, offset + 8 + length)) >>> 0) !== crc) throw new Error("PNG chunk CRC mismatch");
    if (!seen_ihdr && type !== "IHDR") throw new Error("PNG does not start with IHDR");
    if (type === "IHDR") {
      if (seen_ihdr || length !== 13) throw new Error("bad PNG IHDR");
      seen_ihdr = true;
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      const bit_depth = data[8];
      color_type = data[9];
      if (width < 1 || height < 1 || width > MAX_AGENT_ICON_EDGE || height > MAX_AGENT_ICON_EDGE) {
        throw new Error("PNG must be between 1 x 1 and 512 x 512 pixels");
      }
      if (bit_depth !== 8) throw new Error("PNG must use 8-bit channels");
      if (![0, 2, 3, 4, 6].includes(color_type)) throw new Error("unsupported PNG colour type");
      if (data[10] !== 0 || data[11] !== 0) throw new Error("unsupported PNG compression or filter method");
      if (data[12] !== 0) throw new Error("interlaced PNG is not supported");
    } else if (type === "PLTE") {
      palette = Buffer.from(data);
    } else if (type === "tRNS") {
      transparency = Buffer.from(data);
    } else if (type === "IDAT") {
      idat.push(Buffer.from(data));
    } else if (type === "acTL") {
      throw new Error("animated PNG is not supported");
    } else if (type === "IEND") {
      seen_iend = true;
      break;
    }
    offset += 12 + length;
  }
  if (!seen_ihdr || !seen_iend || idat.length === 0) throw new Error("PNG is incomplete");
  const channels = color_type === 2 ? 3 : color_type === 4 ? 2 : color_type === 6 ? 4 : 1;
  const stride = width * channels;
  const expected = (stride + 1) * height;
  let raw: Buffer;
  try {
    raw = zlib.inflateSync(Buffer.concat(idat), { maxOutputLength: expected });
  } catch {
    throw new Error("PNG image data could not be decompressed");
  }
  if (raw.length !== expected) throw new Error("PNG image data has the wrong length");
  const pixels = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)];
    const row_in = y * (stride + 1) + 1;
    const row_out = y * stride;
    const prev_out = row_out - stride;
    for (let x = 0; x < stride; x++) {
      const value = raw[row_in + x];
      const left = x >= channels ? pixels[row_out + x - channels] : 0;
      const up = y > 0 ? pixels[prev_out + x] : 0;
      const up_left = y > 0 && x >= channels ? pixels[prev_out + x - channels] : 0;
      let out: number;
      switch (filter) {
        case 0: out = value; break;
        case 1: out = value + left; break;
        case 2: out = value + up; break;
        case 3: out = value + ((left + up) >> 1); break;
        case 4: out = value + paeth(left, up, up_left); break;
        default: throw new Error("PNG uses an unknown filter");
      }
      pixels[row_out + x] = out & 0xff;
    }
  }
  const rgba = Buffer.alloc(width * height * 4);
  for (let i = 0, n = width * height; i < n; i++) {
    const s = i * channels;
    const d = i * 4;
    if (color_type === 0) {
      rgba[d] = rgba[d + 1] = rgba[d + 2] = pixels[s];
      rgba[d + 3] = transparency && transparency.length >= 2 && pixels[s] === transparency.readUInt16BE(0) ? 0 : 255;
    } else if (color_type === 2) {
      rgba[d] = pixels[s]; rgba[d + 1] = pixels[s + 1]; rgba[d + 2] = pixels[s + 2];
      const key = transparency && transparency.length >= 6 &&
        pixels[s] === transparency.readUInt16BE(0) && pixels[s + 1] === transparency.readUInt16BE(2) && pixels[s + 2] === transparency.readUInt16BE(4);
      rgba[d + 3] = key ? 0 : 255;
    } else if (color_type === 3) {
      const index = pixels[s];
      if (!palette || index * 3 + 2 >= palette.length) throw new Error("PNG palette index out of range");
      rgba[d] = palette[index * 3]; rgba[d + 1] = palette[index * 3 + 1]; rgba[d + 2] = palette[index * 3 + 2];
      rgba[d + 3] = transparency && index < transparency.length ? transparency[index] : 255;
    } else if (color_type === 4) {
      rgba[d] = rgba[d + 1] = rgba[d + 2] = pixels[s];
      rgba[d + 3] = pixels[s + 1];
    } else {
      rgba[d] = pixels[s]; rgba[d + 1] = pixels[s + 1]; rgba[d + 2] = pixels[s + 2]; rgba[d + 3] = pixels[s + 3];
    }
  }
  return { width, height, rgba };
}

/** Box-filter downscale so the pixels sent to the page stay small. */
export function downscale_rgba(img: decoded_png, max_edge: number): decoded_png {
  const longest = Math.max(img.width, img.height);
  if (longest <= max_edge) return img;
  const width = Math.max(1, Math.round((img.width * max_edge) / longest));
  const height = Math.max(1, Math.round((img.height * max_edge) / longest));
  const out = Buffer.alloc(width * height * 4);
  for (let y = 0; y < height; y++) {
    const y0 = Math.floor((y * img.height) / height);
    const y1 = Math.max(y0 + 1, Math.floor(((y + 1) * img.height) / height));
    for (let x = 0; x < width; x++) {
      const x0 = Math.floor((x * img.width) / width);
      const x1 = Math.max(x0 + 1, Math.floor(((x + 1) * img.width) / width));
      let r = 0, g = 0, b = 0, a = 0, count = 0;
      for (let sy = y0; sy < y1; sy++) {
        for (let sx = x0; sx < x1; sx++) {
          const s = (sy * img.width + sx) * 4;
          const alpha = img.rgba[s + 3];
          r += img.rgba[s] * alpha; g += img.rgba[s + 1] * alpha; b += img.rgba[s + 2] * alpha; a += alpha;
          count++;
        }
      }
      const d = (y * width + x) * 4;
      out[d] = a ? Math.round(r / a) : 0;
      out[d + 1] = a ? Math.round(g / a) : 0;
      out[d + 2] = a ? Math.round(b / a) : 0;
      out[d + 3] = count ? Math.round(a / count) : 0;
    }
  }
  return { width, height, rgba: out };
}

/**
 * Load the optional local PNG override. Never throws: any problem returns "rejected" and the monogram is used.
 * Remote URLs and data URIs are refused; only a local file path is accepted.
 */
export function load_agent_icon_override(file_path: string | undefined, expected_sha256?: string): agent_icon_override {
  const p = typeof file_path === "string" ? file_path.trim() : "";
  if (!p) return { state: "none" };
  try {
    if (/^[a-z][a-z0-9+.-]*:/i.test(p) && !/^[a-z]:[\\/]/i.test(p)) throw new Error("icon must be a local PNG file path, not a URL or data URI");
    const stat = fs.statSync(p);
    if (!stat.isFile()) throw new Error("icon path is not a regular file");
    if (stat.size > MAX_AGENT_ICON_BYTES) throw new Error("icon file is larger than 256 KiB");
    const buf = fs.readFileSync(p);
    if (buf.length > MAX_AGENT_ICON_BYTES) throw new Error("icon file is larger than 256 KiB");
    const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
    const want = expected_sha256?.trim().toLowerCase();
    if (want) {
      if (!/^[0-9a-f]{64}$/.test(want)) throw new Error("BCM_AGENT_ICON_SHA256 must be a 64-character hex SHA-256");
      if (want !== sha256) throw new Error("icon file does not match BCM_AGENT_ICON_SHA256");
    }
    const decoded = downscale_rgba(decode_png(buf), AGENT_ICON_RENDER_EDGE);
    return { state: "loaded", width: decoded.width, height: decoded.height, rgba_base64: decoded.rgba.toString("base64"), sha256 };
  } catch (err) {
    const reason = err instanceof Error ? err.message : "icon file could not be read";
    return { state: "rejected", reason: reason.split(p).join("<icon path>") };
  }
}

/** Initials for a monogram: first letters of the first two words, else the first character. */
export function monogram_initials(label: string): string {
  const words = label.split(/[\s._\-/]+/u).filter((w) => /[\p{L}\p{N}]/u.test(w));
  const first_alnum = (w: string) => Array.from(w).find((ch) => /[\p{L}\p{N}]/u.test(ch)) ?? "";
  if (words.length === 0) return "?";
  if (words.length === 1) return first_alnum(words[0]).toUpperCase();
  return (first_alnum(words[0]) + first_alnum(words[1])).toUpperCase();
}

/** Stable colour derived from the agent label (same name, same colour). */
export function monogram_color(label: string): string {
  const hue = (crypto.createHash("sha256").update(label).digest()[0] * 360) / 256;
  return "hsl(" + Math.round(hue) + " 62% 36%)";
}

/**
 * Pick the icon for a resolved agent label. The custom PNG is used only for the label it belongs to
 * (override_label: the configured --agent-name brand, or the fallback label when no agent name is
 * configured), so other agents driving tabs keep their own monograms.
 */
export function resolve_agent_icon(label: string, override: agent_icon_override = { state: "none" }, override_label?: string): agent_icon {
  if (override.state === "loaded" && override_label === label) {
    return { kind: "png", label, width: override.width, height: override.height, rgba_base64: override.rgba_base64, sha256: override.sha256 };
  }
  return { kind: "monogram", label, initials: monogram_initials(label), color: monogram_color(label) };
}

/** Summary for browser_status. Contains no file path and no pixel data. */
export function agent_icon_status(override: agent_icon_override): Record<string, unknown> {
  const out: Record<string, unknown> = {
    default: "monogram",
    bundled_brand_icons: false,
    custom_icon: override.state,
  };
  if (override.state === "loaded") out.custom_icon_sha256 = override.sha256;
  if (override.state === "rejected") out.custom_icon_reason = override.reason;
  return out;
}

/**
 * In-page script that draws the icon on a <canvas> inside a closed shadow root and places the host element
 * at the start of the target container. "cursor" targets the bot cursor badge; "handover" targets the
 * banner inside its shadow root. Replaces any icon host it added earlier.
 */
export function agent_icon_script(icon: agent_icon, target: "cursor" | "handover"): string {
  const spec = JSON.stringify(icon.kind === "png"
    ? { kind: "png", width: icon.width, height: icon.height, rgba: icon.rgba_base64 }
    : { kind: "monogram", initials: icon.initials, color: icon.color });
  return `(() => {
    const SPEC = ${spec};
    const TARGET = ${JSON.stringify(target)};
    let container = null;
    if (TARGET === 'cursor') {
      container = document.getElementById('__bcm-bot-cursor-badge');
    } else {
      const banner = document.getElementById('__bcm_handover');
      const shadow = banner && banner.shadowRoot;
      container = shadow ? shadow.querySelector('.b') : null;
    }
    if (!container) return false;
    for (const old of Array.from(container.querySelectorAll(':scope > [data-bcm-agent-icon-host]'))) old.remove();
    const host = document.createElement('span');
    host.setAttribute('data-bcm-agent-icon-host', TARGET);
    host.setAttribute('aria-hidden', 'true');
    const size = TARGET === 'cursor' ? 14 : 20;
    host.style.cssText = 'display:inline-block;width:' + size + 'px;height:' + size + 'px;vertical-align:middle;margin-right:5px;pointer-events:none;';
    // Use a pristine attachShadow from a fresh same-origin iframe, so a page that wraps the main
    // Element.prototype.attachShadow cannot capture the closed root.
    let attach = Element.prototype.attachShadow;
    const frame = document.createElement('iframe');
    frame.setAttribute('data-bcm-overlay', 'agent-icon');
    frame.setAttribute('aria-hidden', 'true');
    frame.style.cssText = 'display:none!important;';
    try {
      (document.documentElement || document.body).appendChild(frame);
      const pristine = frame.contentWindow && frame.contentWindow.Element && frame.contentWindow.Element.prototype.attachShadow;
      if (typeof pristine === 'function') attach = pristine;
    } catch (e) { /* keep the main-world function */ }
    let root;
    try { root = attach.call(host, { mode: 'closed' }); } finally { frame.remove(); }
    if (!root) return false;
    const canvas = document.createElement('canvas');
    const dpr = 2;
    canvas.width = size * dpr;
    canvas.height = size * dpr;
    canvas.style.cssText = 'display:block;width:' + size + 'px;height:' + size + 'px;';
    const ctx = canvas.getContext('2d');
    if (!ctx) return false;
    ctx.scale(dpr, dpr);
    if (SPEC.kind === 'png') {
      const bin = atob(SPEC.rgba);
      const src = document.createElement('canvas');
      src.width = SPEC.width;
      src.height = SPEC.height;
      const sctx = src.getContext('2d');
      const image = sctx.createImageData(SPEC.width, SPEC.height);
      for (let i = 0; i < image.data.length; i++) image.data[i] = bin.charCodeAt(i);
      sctx.putImageData(image, 0, 0);
      ctx.drawImage(src, 0, 0, size, size);
    } else {
      ctx.beginPath();
      ctx.arc(size / 2, size / 2, size / 2, 0, Math.PI * 2);
      ctx.fillStyle = SPEC.color;
      ctx.fill();
      ctx.fillStyle = '#ffffff';
      ctx.font = '700 ' + Math.round(size * (SPEC.initials.length > 1 ? 0.46 : 0.62)) + 'px system-ui, -apple-system, sans-serif';
      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';
      ctx.fillText(SPEC.initials, size / 2, size / 2 + 0.5);
    }
    root.appendChild(canvas);
    container.insertBefore(host, container.firstChild);
    return true;
  })()`;
}
