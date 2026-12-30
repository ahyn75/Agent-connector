/**
 * Pure-Node.js ZIP Archive Writer & Reader (Zero external dependencies)
 * Uses node:zlib raw DEFLATE + CRC32 (works on Node 18+).
 */

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(buf) {
  if (typeof zlib.crc32 === 'function') {
    return zlib.crc32(buf) >>> 0;
  }
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = (CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8)) >>> 0;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function dosDateTime(date = new Date()) {
  const year = Math.max(1980, date.getFullYear());
  const month = date.getMonth() + 1;
  const day = date.getDate();
  const hours = date.getHours();
  const mins = date.getMinutes();
  const secs = Math.floor(date.getSeconds() / 2);
  const dosDate = ((year - 1980) << 9) | (month << 5) | day;
  const dosTime = (hours << 11) | (mins << 5) | secs;
  return { dosDate, dosTime };
}

/**
 * Build a ZIP Buffer from entries: [{ name: 'path/to/file.php', data: Buffer|string, isDir?: boolean, mtime?: Date }]
 */
export function buildZipBuffer(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    let name = String(entry.name || '').replace(/\\/g, '/').replace(/^\/+/, '');
    if (!name) continue;
    const isDir = Boolean(entry.isDir) || name.endsWith('/');
    if (isDir && !name.endsWith('/')) name += '/';

    const nameBuf = Buffer.from(name, 'utf8');
    const rawData = isDir
      ? Buffer.alloc(0)
      : Buffer.isBuffer(entry.data)
        ? entry.data
        : Buffer.from(String(entry.data ?? ''), 'utf8');

    const crc = isDir ? 0 : crc32(rawData);
    let method = 0;
    let payload = rawData;
    if (!isDir && rawData.length > 0) {
      const deflated = zlib.deflateRawSync(rawData, { level: 6 });
      if (deflated.length < rawData.length) {
        method = 8;
        payload = deflated;
      }
    }

    const { dosDate, dosTime } = dosDateTime(entry.mtime instanceof Date ? entry.mtime : new Date());
    const flags = 0x0800; // UTF-8 filenames

    // Local file header (30 bytes + name)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4); // version needed
    lfh.writeUInt16LE(flags, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(dosTime, 10);
    lfh.writeUInt16LE(dosDate, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(payload.length, 18);
    lfh.writeUInt32LE(rawData.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28); // extra len

    localParts.push(lfh, nameBuf, payload);

    // Central directory header (46 bytes + name)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4); // version made by
    cdh.writeUInt16LE(20, 6); // version needed
    cdh.writeUInt16LE(flags, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(dosTime, 12);
    cdh.writeUInt16LE(dosDate, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(payload.length, 20);
    cdh.writeUInt32LE(rawData.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30); // extra len
    cdh.writeUInt16LE(0, 32); // comment len
    cdh.writeUInt16LE(0, 34); // disk number start
    cdh.writeUInt16LE(0, 36); // internal attrs
    cdh.writeUInt32LE(isDir ? 0x10 : 0x20, 38); // external attrs
    cdh.writeUInt32LE(offset, 42);

    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + payload.length;
  }

  const centralDirBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // disk start
  eocd.writeUInt16LE(centralParts.length / 2, 8);
  eocd.writeUInt16LE(centralParts.length / 2, 10);
  eocd.writeUInt32LE(centralDirBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20); // comment len

  return Buffer.concat([...localParts, centralDirBuf, eocd]);
}

/**
 * Recursively collect a directory into a ZIP file.
 */
export function zipDirectory(sourceDir, outZipPath, options = {}) {
  const prefix = options.prefix ? String(options.prefix).replace(/\\/g, '/').replace(/^\/+|\/+$/g, '') : '';
  const excludes = new Set((options.exclude || ['.git', 'node_modules', '.agent-bridge']).map((s) => s.toLowerCase()));
  const entries = [];

  function walk(absDir, relDir) {
    const items = fs.readdirSync(absDir, { withFileTypes: true });
    items.sort((a, b) => a.name.localeCompare(b.name));
    for (const item of items) {
      if (item.isSymbolicLink()) continue;
      const childRel = relDir ? `${relDir}/${item.name}` : item.name;
      if (excludes.has(item.name.toLowerCase()) || excludes.has(childRel.toLowerCase())) continue;
      const childAbs = path.join(absDir, item.name);
      const stat = fs.statSync(childAbs);
      const zipName = prefix ? `${prefix}/${childRel}` : childRel;
      if (item.isDirectory()) {
        entries.push({ name: zipName + '/', isDir: true, mtime: stat.mtime });
        walk(childAbs, childRel);
      } else if (item.isFile()) {
        entries.push({ name: zipName, data: fs.readFileSync(childAbs), mtime: stat.mtime });
      }
    }
  }

  walk(sourceDir, '');
  const zipBuf = buildZipBuffer(entries);
  fs.mkdirSync(path.dirname(outZipPath), { recursive: true });
  fs.writeFileSync(outZipPath, zipBuf);
  return { zipPath: outZipPath, entries: entries.length, bytes: zipBuf.length };
}

/**
 * Read entries metadata (and optionally extract buffers) from a ZIP buffer.
 */
export function readZipBuffer(zipBuf, extractData = false) {
  let eocdOffset = -1;
  const minOffset = Math.max(0, zipBuf.length - 65557);
  for (let i = zipBuf.length - 22; i >= minOffset; i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error('Invalid ZIP archive: EOCD record not found.');
  }
  const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  const cdOffset = zipBuf.readUInt32LE(eocdOffset + 16);
  let ptr = cdOffset;
  const entries = [];

  for (let i = 0; i < totalEntries; i++) {
    if (ptr + 46 > zipBuf.length || zipBuf.readUInt32LE(ptr) !== 0x02014b50) {
      throw new Error('Invalid ZIP archive: corrupt central directory entry.');
    }
    const method = zipBuf.readUInt16LE(ptr + 10);
    const crc = zipBuf.readUInt32LE(ptr + 16);
    const compSize = zipBuf.readUInt32LE(ptr + 20);
    const uncompSize = zipBuf.readUInt32LE(ptr + 24);
    const nameLen = zipBuf.readUInt16LE(ptr + 28);
    const extraLen = zipBuf.readUInt16LE(ptr + 30);
    const commentLen = zipBuf.readUInt16LE(ptr + 32);
    const localOffset = zipBuf.readUInt32LE(ptr + 42);
    const name = zipBuf.subarray(ptr + 46, ptr + 46 + nameLen).toString('utf8');
    const isDir = name.endsWith('/');

    const item = { name, isDir, method, crc, compressedSize: compSize, size: uncompSize };
    if (extractData && !isDir) {
      if (localOffset + 30 > zipBuf.length || zipBuf.readUInt32LE(localOffset) !== 0x04034b50) {
        throw new Error(`Invalid local header for ZIP entry: ${name}`);
      }
      const lNameLen = zipBuf.readUInt16LE(localOffset + 26);
      const lExtraLen = zipBuf.readUInt16LE(localOffset + 28);
      const dataStart = localOffset + 30 + lNameLen + lExtraLen;
      const compData = zipBuf.subarray(dataStart, dataStart + compSize);
      if (method === 0) {
        item.data = Buffer.from(compData);
      } else if (method === 8) {
        item.data = zlib.inflateRawSync(compData, { maxOutputLength: 100 * 1024 * 1024 });
      } else {
        throw new Error(`Unsupported ZIP compression method ${method} for ${name}`);
      }
    }
    entries.push(item);
    ptr += 46 + nameLen + extraLen + commentLen;
  }

  return entries;
}
