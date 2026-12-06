'use strict';
// Frida agent: stream the FairPlay-decrypted pages of every app module.
// FairPlay decrypts pages as they are mapped, so reading the range from the
// running process yields plaintext. Nothing is written on the device.
const CHUNK = 4 * 1024 * 1024;
const LC_ENCRYPTION_INFO = 0x21;
const LC_ENCRYPTION_INFO_64 = 0x2c;

function encryptionOf(base) {
  const magic = base.readU32();
  if (magic !== 0xfeedfacf && magic !== 0xfeedface) return null;
  const ncmds = base.add(16).readU32();
  let p = base.add(magic === 0xfeedfacf ? 32 : 28);
  for (let i = 0; i < ncmds; i += 1) {
    const cmd = p.readU32();
    const size = p.add(4).readU32();
    if (cmd === LC_ENCRYPTION_INFO || cmd === LC_ENCRYPTION_INFO_64) {
      return { cryptoff: p.add(8).readU32(), cryptsize: p.add(12).readU32(), cryptid: p.add(16).readU32() };
    }
    if (size < 8) return null;
    p = p.add(size);
  }
  return null;
}

rpc.exports = {
  dump() {
    let count = 0;
    for (const m of Process.enumerateModules()) {
      if (!m.path.includes('.app/')) continue;
      let enc;
      try { enc = encryptionOf(m.base); } catch (e) { continue; }
      if (!enc || enc.cryptid === 0) continue;
      const cputype = m.base.add(4).readS32();
      const cpusubtype = m.base.add(8).readS32();
      for (let off = 0; off < enc.cryptsize; off += CHUNK) {
        const len = Math.min(CHUNK, enc.cryptsize - off);
        const bytes = m.base.add(enc.cryptoff + off).readByteArray(len);
        send({ t: 'chunk', index: count, path: m.path, cputype, cpusubtype, cryptoff: enc.cryptoff, cryptsize: enc.cryptsize, off, last: off + len >= enc.cryptsize }, bytes);
      }
      count += 1;
    }
    return count;
  },
};
