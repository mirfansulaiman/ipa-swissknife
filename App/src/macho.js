'use strict';
// Minimal Mach-O reader/patcher for FairPlay decryption: find LC_ENCRYPTION_INFO(_64)
// in each slice, overwrite the encrypted range with dumped bytes, set cryptid to 0.
const fs = require('node:fs');

const MH_MAGIC_64 = 0xfeedfacf;
const MH_MAGIC = 0xfeedface;
const FAT_MAGIC = 0xcafebabe;
const FAT_MAGIC_64 = 0xcafebabf;
const LC_ENCRYPTION_INFO = 0x21;
const LC_ENCRYPTION_INFO_64 = 0x2c;
const LC_SEGMENT_64 = 0x19;

function cstr(buf, start, len) {
  let end = start;
  while (end < start + len && buf[end] !== 0) end += 1;
  return buf.toString('latin1', start, end);
}

// Slices of a thin or fat file: [{ offset, size, cputype, cpusubtype }].
function slices(buf) {
  const magicBE = buf.readUInt32BE(0);
  if (magicBE === FAT_MAGIC || magicBE === FAT_MAGIC_64) {
    const wide = magicBE === FAT_MAGIC_64;
    const n = buf.readUInt32BE(4);
    const out = [];
    for (let i = 0; i < n; i += 1) {
      const at = 8 + i * (wide ? 32 : 20);
      out.push({
        cputype: buf.readInt32BE(at),
        cpusubtype: buf.readInt32BE(at + 4),
        offset: wide ? Number(buf.readBigUInt64BE(at + 8)) : buf.readUInt32BE(at + 8),
        size: wide ? Number(buf.readBigUInt64BE(at + 16)) : buf.readUInt32BE(at + 12),
      });
    }
    return out;
  }
  const magicLE = buf.readUInt32LE(0);
  if (magicLE === MH_MAGIC_64 || magicLE === MH_MAGIC) {
    return [{ offset: 0, size: buf.length, cputype: buf.readInt32LE(4), cpusubtype: buf.readInt32LE(8) }];
  }
  return [];
}

// Encryption command of one slice, or null when it has none.
function encryptionOf(buf, slice) {
  const base = slice.offset;
  const magic = buf.readUInt32LE(base);
  if (magic !== MH_MAGIC_64 && magic !== MH_MAGIC) return null;
  const headerSize = magic === MH_MAGIC_64 ? 32 : 28;
  const ncmds = buf.readUInt32LE(base + 16);
  let at = base + headerSize;
  for (let i = 0; i < ncmds; i += 1) {
    const cmd = buf.readUInt32LE(at);
    const size = buf.readUInt32LE(at + 4);
    if (size < 8 || at + size > buf.length) return null;
    if (cmd === LC_ENCRYPTION_INFO || cmd === LC_ENCRYPTION_INFO_64) {
      return {
        cmdOffset: at,
        cryptoff: buf.readUInt32LE(at + 8),
        cryptsize: buf.readUInt32LE(at + 12),
        cryptid: buf.readUInt32LE(at + 16),
      };
    }
    at += size;
  }
  return null;
}

// The file's slices (fat or thin), reading only the small header region.
function readFileSlices(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const head = Buffer.alloc(Math.min(fs.fstatSync(fd).size, 1 << 20));
    const n = fs.readSync(fd, head, 0, head.length, 0);
    if (n < 32) return [];
    return slices(head);
  } catch {
    return []; // not a Mach-O
  } finally {
    fs.closeSync(fd);
  }
}

// Every slice of the file that is still encrypted. Reads only headers.
function encryptedSlices(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const out = [];
    for (const s of readFileSlices(file)) {
      const enc = readSliceHeader(fd, s);
      if (enc && enc.cryptid !== 0) out.push({ ...s, ...enc });
    }
    return out;
  } catch {
    return []; // not a Mach-O
  } finally {
    fs.closeSync(fd);
  }
}

function readSliceHeader(fd, s) {
  const head = Buffer.alloc(1 << 16);
  fs.readSync(fd, head, 0, head.length, s.offset);
  return encryptionOf(head, { ...s, offset: 0 });
}

// Every __TEXT/__DATA-style section of one (arm64) slice: [{ segname, sectname,
// offset, size }]. Offsets are file offsets, ready to pread for content (static
// analysis entropy sampling, for example). 32-bit (LC_SEGMENT) slices are
// skipped; no supported iOS binary is 32-bit any more.
function sections64(buf, slice) {
  const base = slice.offset;
  if (buf.readUInt32LE(base) !== MH_MAGIC_64) return [];
  const ncmds = buf.readUInt32LE(base + 16);
  let at = base + 32;
  const sections = [];
  for (let i = 0; i < ncmds; i += 1) {
    const cmd = buf.readUInt32LE(at);
    const size = buf.readUInt32LE(at + 4);
    if (size < 8 || at + size > buf.length) break;
    if (cmd === LC_SEGMENT_64) {
      const nsects = buf.readUInt32LE(at + 64);
      let sat = at + 72;
      for (let j = 0; j < nsects && sat + 80 <= at + size; j += 1) {
        sections.push({
          segname: cstr(buf, sat + 16, 16),
          sectname: cstr(buf, sat, 16),
          size: Number(buf.readBigUInt64LE(sat + 40)),
          offset: slice.offset + buf.readUInt32LE(sat + 48),
        });
        sat += 80;
      }
    }
    at += size;
  }
  return sections;
}

// Reads a slice's full load-command region (not just the 64 KiB header cap
// used for the encryption check) so sections64() sees every segment, even on
// a binary with an unusually large number of load commands.
function readSlice(file, slice) {
  const fd = fs.openSync(file, 'r');
  try {
    const size = Math.min(slice.size, 1 << 22); // 4 MiB is generous for load commands
    const head = Buffer.alloc(size);
    fs.readSync(fd, head, 0, size, slice.offset);
    return sections64(head, { ...slice, offset: 0 }).map((s) => ({ ...s, offset: s.offset + slice.offset }));
  } finally {
    fs.closeSync(fd);
  }
}

// Picks the slice a running process maps: same cputype, then same subtype.
function pickSlice(list, cputype, cpusubtype) {
  const same = list.filter((s) => s.cputype === cputype);
  const sub = (v) => v & 0xffffff;
  return same.find((s) => sub(s.cpusubtype) === sub(cpusubtype)) || same[0] || null;
}

// Writes `plain` over the encrypted range of the matching slice and clears cryptid.
function patchDecrypted(file, { cputype, cpusubtype, cryptoff, cryptsize, plain }) {
  if (plain.length !== cryptsize) throw new Error(`dump is ${plain.length} bytes, expected ${cryptsize}`);
  const fd = fs.openSync(file, 'r+');
  try {
    const size = fs.fstatSync(fd).size;
    const head = Buffer.alloc(Math.min(size, 1 << 20));
    fs.readSync(fd, head, 0, head.length, 0);
    const slice = pickSlice(slices(head), cputype, cpusubtype);
    if (!slice) throw new Error('no matching slice in file');
    const enc = readSliceHeader(fd, slice);
    if (!enc) throw new Error('slice has no encryption command');
    if (enc.cryptoff !== cryptoff || enc.cryptsize !== cryptsize) throw new Error('encrypted range differs from the dump');
    fs.writeSync(fd, plain, 0, plain.length, slice.offset + cryptoff);
    const zero = Buffer.alloc(4);
    fs.writeSync(fd, zero, 0, 4, slice.offset + enc.cmdOffset + 16);
    return { sliceOffset: slice.offset };
  } finally {
    fs.closeSync(fd);
  }
}

module.exports = { slices, encryptionOf, encryptedSlices, pickSlice, patchDecrypted, sections64, readSlice, readFileSlices };
