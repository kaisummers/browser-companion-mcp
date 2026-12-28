#!/usr/bin/env node
/**
 * AG-CR-204: Package all bundled extensions for 0.6.0 RC beta / release distribution.
 * Verifies the User Session Bridge pinned manifest key derives the exact expected Chromium ID
 * (phphcmpmnkimbbbcagdljajjfmmhanfp) so existing testers upgrade cleanly without changing IDs.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const EXPECTED_USB_EXTENSION_ID = "phphcmpmnkimbbbcagdljajjfmmhanfp";
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function derive_chromium_id(base64_key) {
  const der = Buffer.from(String(base64_key || "").replace(/\s+/g, ""), "base64");
  if (der.length < 32) throw new Error("Pinned manifest key DER payload is too short");
  const hash = crypto.createHash("sha256").update(der).digest();
  let out = "";
  for (let i = 0; i < 16; i++) {
    out += String.fromCharCode(97 + (hash[i] >> 4));
    out += String.fromCharCode(97 + (hash[i] & 0x0f));
  }
  return out;
}

function sha256_file(file_path) {
  return crypto.createHash("sha256").update(fs.readFileSync(file_path)).digest("hex");
}

import zlib from "node:zlib";

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ 0xffffffff) >>> 0;
}

function create_zip(src_dir, files, out_zip) {
  fs.rmSync(out_zip, { force: true });
  const local_parts = [];
  const central_parts = [];
  let offset = 0;
  for (const rel of files) {
    const name_buf = Buffer.from(rel.replace(/\\/g, "/"), "utf8");
    const raw = fs.readFileSync(path.join(src_dir, rel));
    const comp = zlib.deflateRawSync(raw, { level: 9 });
    const crc = crc32(raw);

    const lh = Buffer.alloc(30 + name_buf.length);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4);
    lh.writeUInt16LE(0, 6);
    lh.writeUInt16LE(8, 8);
    lh.writeUInt16LE(0, 10);
    lh.writeUInt16LE(0x21, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(comp.length, 18);
    lh.writeUInt32LE(raw.length, 22);
    lh.writeUInt16LE(name_buf.length, 26);
    lh.writeUInt16LE(0, 28);
    name_buf.copy(lh, 30);
    local_parts.push(lh, comp);

    const ch = Buffer.alloc(46 + name_buf.length);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4);
    ch.writeUInt16LE(20, 6);
    ch.writeUInt16LE(0, 8);
    ch.writeUInt16LE(8, 10);
    ch.writeUInt16LE(0, 12);
    ch.writeUInt16LE(0x21, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(comp.length, 20);
    ch.writeUInt32LE(raw.length, 24);
    ch.writeUInt16LE(name_buf.length, 28);
    ch.writeUInt16LE(0, 30);
    ch.writeUInt16LE(0, 32);
    ch.writeUInt16LE(0, 34);
    ch.writeUInt16LE(0, 36);
    ch.writeUInt32LE(0, 38);
    ch.writeUInt32LE(offset, 42);
    name_buf.copy(ch, 46);
    central_parts.push(ch);

    offset += lh.length + comp.length;
  }
  const central_buf = Buffer.concat(central_parts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(central_buf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  fs.writeFileSync(out_zip, Buffer.concat([...local_parts, central_buf, eocd]));
}

const args = process.argv.slice(2);
let out_dir = path.join(ROOT, "release-extensions");
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--out-dir" && args[i + 1]) out_dir = path.resolve(args[++i]);
}
fs.mkdirSync(out_dir, { recursive: true });

// 1. User Session Bridge (Chrome, Brave, Edge)
const usb_dir = path.join(ROOT, "extension", "user-session-bridge");
const usb_manifest = JSON.parse(fs.readFileSync(path.join(usb_dir, "manifest.json"), "utf8"));
const derived_id = derive_chromium_id(usb_manifest.key);
if (derived_id !== EXPECTED_USB_EXTENSION_ID) {
  throw new Error(`Pinned User Session Bridge extension ID mismatch: got ${derived_id}, expected ${EXPECTED_USB_EXTENSION_ID}`);
}
const usb_zip = path.join(out_dir, `user-session-bridge-v${usb_manifest.version}.zip`);
create_zip(usb_dir, ["manifest.json", "background.js", "popup.html", "popup.js"], usb_zip);

// 2. Tab Groups MV3 Helper
const tg_dir = path.join(ROOT, "extension");
const tg_manifest = JSON.parse(fs.readFileSync(path.join(tg_dir, "manifest.json"), "utf8"));
const tg_zip = path.join(out_dir, `tab-groups-helper-v${tg_manifest.version}.zip`);
create_zip(tg_dir, ["manifest.json", "background.js"], tg_zip);

// 3. GNOME Shell Focus Helper
const gh_dir = path.join(ROOT, "gnome-extension", "browser-companion-focus@ksdm");
const gh_manifest = JSON.parse(fs.readFileSync(path.join(gh_dir, "metadata.json"), "utf8"));
const gh_zip = path.join(out_dir, `gnome-focus-helper-v${gh_manifest.version}.zip`);
create_zip(gh_dir, fs.readdirSync(gh_dir).filter((f) => fs.statSync(path.join(gh_dir, f)).isFile()).sort(), gh_zip);

const summary = {
  generated_at: new Date().toISOString(),
  extensions: [
    {
      name: "user-session-bridge",
      version: usb_manifest.version,
      pinned_extension_id: derived_id,
      browsers: ["chrome", "brave", "edge", "chromium"],
      file: path.basename(usb_zip),
      sha256: sha256_file(usb_zip),
    },
    {
      name: "tab-groups-helper",
      version: tg_manifest.version,
      browsers: ["chrome", "brave", "edge", "chromium"],
      file: path.basename(tg_zip),
      sha256: sha256_file(tg_zip),
    },
    {
      name: "gnome-focus-helper",
      version: String(gh_manifest.version),
      uuid: gh_manifest.uuid,
      platform: "linux-gnome-wayland",
      file: path.basename(gh_zip),
      sha256: sha256_file(gh_zip),
    },
  ],
};

const summary_path = path.join(out_dir, "extensions-manifest.json");
fs.writeFileSync(summary_path, JSON.stringify(summary, null, 2) + "\n", "utf8");

// Self-verify each written archive on disk against the checksums recorded in extensions-manifest.json.
const written_manifest = JSON.parse(fs.readFileSync(summary_path, "utf8"));
for (const ext of written_manifest.extensions) {
  const actual = sha256_file(path.join(out_dir, ext.file));
  if (actual !== ext.sha256) {
    throw new Error(`Checksum self-verification failed for ${ext.file}: manifest ${ext.sha256} !== disk ${actual}`);
  }
}
process.stdout.write(`Packaged 3 extensions into ${out_dir}:\n`);
for (const ext of summary.extensions) {
  process.stdout.write(`  - ${ext.file} (v${ext.version}, sha256=${ext.sha256.slice(0, 12)}...)\n`);
}
