'use strict';
// Minimal XML plist reader and writer. Covers the types found in Info.plist,
// .mobileprovision payloads and entitlements. Binary plists must be converted
// first (plutil -convert xml1).

const ENTITIES = { '&lt;': '<', '&gt;': '>', '&amp;': '&', '&quot;': '"', '&apos;': "'" };

function decode(text) {
  return text.replace(/&(lt|gt|amp|quot|apos);/g, (m) => ENTITIES[m]);
}

function encode(text) {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function parse(xml) {
  const body = String(xml).replace(/<\?xml[^>]*\?>/, '').replace(/<!DOCTYPE[^>]*>/, '');
  const re = /<(\/?)([a-zA-Z]+)(?:\s[^<>]*?)?(\/?)>|([^<]+)/g;
  const tokens = [];
  let m;
  while ((m = re.exec(body)) !== null) {
    if (m[4] !== undefined) {
      if (m[4].trim() !== '') tokens.push({ type: 'text', value: m[4] });
    } else {
      tokens.push({ type: m[1] ? 'close' : m[3] ? 'empty' : 'open', name: m[2] });
    }
  }

  let pos = 0;
  const peek = () => tokens[pos];

  function readText(name) {
    let value = '';
    if (peek() && peek().type === 'text') value = tokens[pos++].value;
    const close = tokens[pos++];
    if (!close || close.type !== 'close' || close.name !== name) {
      throw new Error(`Malformed plist: expected </${name}>`);
    }
    return value;
  }

  function readValue() {
    const tok = tokens[pos++];
    if (!tok) throw new Error('Malformed plist: unexpected end');
    if (tok.type === 'empty') {
      if (tok.name === 'true') return true;
      if (tok.name === 'false') return false;
      if (tok.name === 'dict') return {};
      if (tok.name === 'array') return [];
      if (tok.name === 'string') return '';
      throw new Error(`Malformed plist: unexpected <${tok.name}/>`);
    }
    if (tok.type !== 'open') throw new Error('Malformed plist: expected a value');
    switch (tok.name) {
      case 'dict': {
        const out = {};
        while (peek() && peek().type !== 'close') {
          const k = tokens[pos++];
          if (k.type !== 'open' || k.name !== 'key') throw new Error('Malformed plist: expected <key>');
          const key = decode(readText('key'));
          out[key] = readValue();
        }
        pos++; // </dict>
        return out;
      }
      case 'array': {
        const out = [];
        while (peek() && peek().type !== 'close') out.push(readValue());
        pos++; // </array>
        return out;
      }
      case 'string': return decode(readText('string'));
      case 'integer': return parseInt(readText('integer'), 10);
      case 'real': return parseFloat(readText('real'));
      case 'date': return new Date(readText('date'));
      case 'data': return Buffer.from(readText('data').replace(/\s+/g, ''), 'base64');
      default: throw new Error(`Malformed plist: unsupported <${tok.name}>`);
    }
  }

  while (peek() && !(peek().type === 'open' && peek().name === 'plist')) pos++;
  if (!peek()) throw new Error('Malformed plist: no <plist> element');
  pos++;
  return readValue();
}

function build(value) {
  const lines = [];
  function emit(v, indent) {
    const pad = '\t'.repeat(indent);
    if (v === true) return lines.push(`${pad}<true/>`);
    if (v === false) return lines.push(`${pad}<false/>`);
    if (typeof v === 'number') {
      return lines.push(Number.isInteger(v) ? `${pad}<integer>${v}</integer>` : `${pad}<real>${v}</real>`);
    }
    if (typeof v === 'string') return lines.push(`${pad}<string>${encode(v)}</string>`);
    if (v instanceof Date) return lines.push(`${pad}<date>${v.toISOString().replace(/\.\d+Z$/, 'Z')}</date>`);
    if (Buffer.isBuffer(v)) return lines.push(`${pad}<data>${v.toString('base64')}</data>`);
    if (Array.isArray(v)) {
      lines.push(`${pad}<array>`);
      v.forEach((item) => emit(item, indent + 1));
      return lines.push(`${pad}</array>`);
    }
    if (v && typeof v === 'object') {
      lines.push(`${pad}<dict>`);
      for (const [k, item] of Object.entries(v)) {
        lines.push(`${pad}\t<key>${encode(k)}</key>`);
        emit(item, indent + 1);
      }
      return lines.push(`${pad}</dict>`);
    }
    throw new Error(`Cannot serialize ${typeof v} into a plist`);
  }
  emit(value, 0);
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    ...lines,
    '</plist>',
    '',
  ].join('\n');
}

module.exports = { parse, build };
