(function (root) {
  'use strict';

  const REQUIRED = ['Cluster', 'Namespace', 'Deployment', 'Image', 'Component', 'Component Version', 'CVE', 'Severity'];
  const MAX_BYTES = 30 * 1024 * 1024;
  const decoder = new TextDecoder('utf-8', { fatal: true });

  function parseCSV(text) {
    if (typeof text !== 'string') throw new Error('CSV input must be text');
    text = text.replace(/^\uFEFF/, '');
    const records = [];
    let record = [], field = '', state = 'start', pending = false;
    function endField() { record.push(field); field = ''; state = 'start'; }
    function endRecord() { endField(); records.push(record); record = []; pending = false; }
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      pending = true;
      if (state === 'quoted') {
        if (c === '"') {
          if (text[i + 1] === '"') { field += '"'; i++; }
          else state = 'closed';
        } else field += c;
      } else if (c === ',') endField();
      else if (c === '\r' || c === '\n') {
        if (c === '\r' && text[i + 1] === '\n') i++;
        endRecord();
      } else if (state === 'closed') throw new Error('Malformed CSV: text after closing quote');
      else if (c === '"') {
        if (state !== 'start') throw new Error('Malformed CSV: quote in unquoted field');
        state = 'quoted';
      } else { field += c; state = 'plain'; }
    }
    if (state === 'quoted') throw new Error('Malformed CSV: unterminated quoted field');
    if (pending) endRecord();
    if (!records.length) throw new Error('CSV is empty');
    const headers = records.shift();
    if (headers.some(h => !h.trim())) throw new Error('CSV has an empty header');
    if (new Set(headers).size !== headers.length) throw new Error('CSV has duplicate headers');
    const missing = REQUIRED.filter(h => !headers.includes(h));
    if (missing.length) throw new Error('CSV missing required headers: ' + missing.join(', '));
    const rows = records.map((values, i) => {
      if (values.length !== headers.length) throw new Error('CSV row ' + (i + 2) + ' has an incorrect number of fields');
      return Object.fromEntries(headers.map((h, j) => [h, values[j]]));
    });
    return { rows, headers };
  }

  const crcTable = Array.from({ length: 256 }, (_, n) => {
    for (let i = 0; i < 8; i++) n = (n & 1) ? 0xedb88320 ^ (n >>> 1) : n >>> 1;
    return n >>> 0;
  });
  function crc32(bytes) {
    let crc = 0xffffffff;
    for (const byte of bytes) crc = crcTable[(crc ^ byte) & 255] ^ (crc >>> 8);
    return (crc ^ 0xffffffff) >>> 0;
  }

  async function unzipCSV(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    function check(offset, length, end = bytes.length) {
      if (!Number.isSafeInteger(offset) || offset < 0 || length < 0 || offset + length > end) throw new Error('Truncated or invalid ZIP bounds');
    }
    const u16 = p => { check(p, 2); return view.getUint16(p, true); };
    const u32 = p => { check(p, 4); return view.getUint32(p, true); };
    let eocd = -1;
    for (let p = bytes.length - 22; p >= Math.max(0, bytes.length - 65557); p--) {
      if (u32(p) === 0x06054b50 && p + 22 + u16(p + 20) === bytes.length) { eocd = p; break; }
    }
    if (eocd < 0) throw new Error('Truncated or invalid ZIP end record');
    if (u16(eocd + 4) || u16(eocd + 6) || u16(eocd + 8) !== u16(eocd + 10)) throw new Error('Multi-disk ZIP is unsupported');
    const count = u16(eocd + 10), size = u32(eocd + 12), start = u32(eocd + 16);
    if (!count || count > 100) throw new Error('ZIP entry limit exceeded or archive is empty');
    check(start, size, eocd);
    if (start + size !== eocd) throw new Error('Unsupported or invalid ZIP central directory');
    let p = start, total = 0;
    const csvEntries = [], ranges = [];
    for (let i = 0; i < count; i++) {
      check(p, 46, start + size);
      if (u32(p) !== 0x02014b50) throw new Error('Invalid ZIP central directory entry');
      const flags = u16(p + 8), method = u16(p + 10), crc = u32(p + 16);
      const compressed = u32(p + 20), uncompressed = u32(p + 24);
      const nameLength = u16(p + 28), extraLength = u16(p + 30), commentLength = u16(p + 32), local = u32(p + 42);
      if (flags & (1 | 64 | 8192)) throw new Error('Encrypted ZIP is unsupported');
      if (method !== 0 && method !== 8) throw new Error('Unsupported ZIP compression method');
      if (u16(p + 34) || compressed === 0xffffffff || uncompressed === 0xffffffff || local === 0xffffffff) throw new Error('ZIP64 or multi-disk ZIP is unsupported');
      total += uncompressed;
      if (total > MAX_BYTES) throw new Error('ZIP uncompressed size limit exceeded');
      check(p + 46, nameLength + extraLength + commentLength, start + size);
      const nameBytes = bytes.subarray(p + 46, p + 46 + nameLength);
      const name = decoder.decode(nameBytes);
      check(local, 30, start);
      if (u32(local) !== 0x04034b50 || u16(local + 6) !== flags || u16(local + 8) !== method) throw new Error('Invalid ZIP local header');
      const localNameLength = u16(local + 26), localExtraLength = u16(local + 28);
      const dataStart = local + 30 + localNameLength + localExtraLength;
      check(local + 30, localNameLength + localExtraLength, start);
      if (localNameLength !== nameLength || !nameBytes.every((b, j) => b === bytes[local + 30 + j])) throw new Error('ZIP filename mismatch');
      if (!(flags & 8) && (u32(local + 14) !== crc || u32(local + 18) !== compressed || u32(local + 22) !== uncompressed)) throw new Error('ZIP local size or CRC mismatch');
      check(dataStart, compressed, start);
      ranges.push([local, dataStart + compressed]);
      if (/\.csv$/i.test(name) && !name.endsWith('/')) csvEntries.push({ method, crc, compressed, uncompressed, dataStart });
      p += 46 + nameLength + extraLength + commentLength;
    }
    if (p !== start + size) throw new Error('Invalid ZIP central directory size');
    ranges.sort((a, b) => a[0] - b[0]);
    if (ranges.some((r, i) => i && r[0] < ranges[i - 1][1])) throw new Error('Overlapping ZIP entries');
    if (csvEntries.length !== 1) throw new Error('ZIP must contain exactly one CSV file');
    const entry = csvEntries[0];
    const data = bytes.subarray(entry.dataStart, entry.dataStart + entry.compressed);
    let output;
    if (entry.method === 0) output = data;
    else {
      if (typeof DecompressionStream === 'undefined') throw new Error('This browser does not support ZIP decompression');
      const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
      const chunks = [];
      let length = 0;
      try {
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          length += value.length;
          if (length > entry.uncompressed || length > MAX_BYTES) throw new Error('ZIP decompressed size limit exceeded');
          chunks.push(value);
        }
      } catch (error) { await reader.cancel().catch(() => {}); throw error; }
      output = new Uint8Array(length);
      let offset = 0;
      for (const chunk of chunks) { output.set(chunk, offset); offset += chunk.length; }
    }
    if (output.length !== entry.uncompressed || crc32(output) !== entry.crc) throw new Error('ZIP size or CRC integrity check failed');
    return decoder.decode(output);
  }

  async function readFile(file) {
    if (!file || typeof file.arrayBuffer !== 'function') throw new Error('Select a CSV or ZIP file');
    const fileName = file.name || 'report.csv';
    const zip = /\.zip$/i.test(fileName);
    if (!zip && !/\.csv$/i.test(fileName)) throw new Error('Select a CSV or ZIP file');
    if (file.size > (zip ? 64 * 1024 * 1024 : MAX_BYTES)) throw new Error('File size limit exceeded');
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (bytes.length > (zip ? 64 * 1024 * 1024 : MAX_BYTES)) throw new Error('File size limit exceeded');
    return { ...parseCSV(zip ? await unzipCSV(bytes) : decoder.decode(bytes)), fileName };
  }

  const isTrue = value => String(value ?? '').trim().toLowerCase() === 'true';
  function summarize(rows) {
    return {
      findings: rows.length,
      cves: new Set(rows.map(r => r.CVE)).size,
      workloads: new Set(rows.map(r => JSON.stringify([r.Cluster, r.Namespace, r.Deployment]))).size,
      images: new Set(rows.map(r => r.Image)).size,
      critical: rows.filter(r => String(r.Severity).trim().toUpperCase() === 'CRITICAL').length,
      kev: rows.filter(r => isTrue(r['CISA KEV'])).length,
      ransomware: rows.filter(r => isTrue(r['Known Ransomware Campaign'])).length,
      fixable: rows.filter(r => isTrue(r.Fixable)).length
    };
  }

  function filterRows(rows, { search = '', severity = '', namespace = '', fixable = '', kev = false, ransomware = false, minEpss = '' } = {}) {
    const query = String(search).trim().toLowerCase();
    const threshold = String(minEpss).trim();
    return rows.filter(row => {
      if (query && !Object.values(row).some(value => String(value).toLowerCase().includes(query))) return false;
      if (severity && String(row.Severity).trim().toLowerCase() !== String(severity).trim().toLowerCase()) return false;
      if (namespace && row.Namespace !== namespace) return false;
      if (fixable !== '' && String(row.Fixable ?? '').trim().toLowerCase() !== String(fixable).trim().toLowerCase()) return false;
      if (kev && !isTrue(row['CISA KEV'])) return false;
      if (ransomware && !isTrue(row['Known Ransomware Campaign'])) return false;
      if (threshold !== '') {
        const value = String(row['EPSS Probability Percentage'] ?? '').trim();
        if (!value || !Number.isFinite(Number(value)) || !Number.isFinite(Number(threshold)) || Number(value) < Number(threshold)) return false;
      }
      return true;
    });
  }

  function toCSV(rows, headers) {
    function encode(value) {
      let text = String(value ?? '');
      if (/^[\s\x00-\x1f]*[=+\-@]/.test(text)) text = "'" + text;
      return /[",\r\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
    }
    return [headers.map(encode).join(','), ...rows.map(row => headers.map(h => encode(row[h])).join(','))].join('\r\n') + '\r\n';
  }

  const api = { parseCSV, readFile, summarize, filterRows, toCSV };
  root.ReportCore = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(globalThis);
