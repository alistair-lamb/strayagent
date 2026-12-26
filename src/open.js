/* strayagent opener: works out what was dropped on it (by content, not by name) and reads it piece by piece: one capture,
 * RustNet's connection records, and any number of agent logs, each gzipped or not, or the one zip strayagent-collect makes. Runs in a Web Worker, or on the page.
 * From strayflow's opener. Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const need = (name, file) => root[name] || require(file);
  const { createParser } = need('StrayParser', './parser.js');
  const Log = need('StrayAgentLog', './agentlog.js');
  const Owners = need('StrayOwners', './owners.js');

  // Read in 8 MB slices: Safari's File.stream() can fail on big files, while slices read fine in every browser.
  const SLICE = 8 << 20;
  function slices(blob) {
    let at = 0;
    return new ReadableStream({
      async pull(c) {
        if (at >= blob.size) { c.close(); return; }
        const end = Math.min(at + SLICE, blob.size);
        c.enqueue(new Uint8Array(await blob.slice(at, end).arrayBuffer()));
        at = end;
      },
    });
  }
  // The files inside a zip, each as { name, size, part, packed } so it can be read piece by piece like any other.
  async function unzip(blob) {
    const at = Math.max(0, blob.size - 65557), tail = new DataView(await blob.slice(at).arrayBuffer());
    let e = tail.byteLength - 22;
    while (e >= 0 && tail.getUint32(e, true) !== 0x06054b50) e--;
    if (e < 0) throw new Error(blob.name + ' is cut short');
    const count = tail.getUint16(e + 10, true), size = tail.getUint32(e + 12, true), from = tail.getUint32(e + 16, true), out = [];
    if (from === 0xffffffff || count === 0xffff) throw new Error(blob.name + ' is too big to open as a zip. Unzip it and open the files inside');
    const dir = new DataView(await blob.slice(from, from + size).arrayBuffer());
    for (let i = 0, p = 0; i < count && p + 46 <= dir.byteLength; i++) {
      const method = dir.getUint16(p + 10, true), packedSize = dir.getUint32(p + 20, true), nameLen = dir.getUint16(p + 28, true), local = dir.getUint32(p + 42, true);
      const name = new TextDecoder().decode(new Uint8Array(dir.buffer, p + 46, nameLen));
      if (!name.endsWith('/') && (method === 0 || method === 8)) {
        const head = new DataView(await blob.slice(local, local + 30).arrayBuffer());
        const data = local + 30 + head.getUint16(26, true) + head.getUint16(28, true);
        out.push({ name, size: dir.getUint32(p + 24, true), part: blob.slice(data, data + packedSize), packed: method === 8 });
      }
      p += 46 + nameLen + dir.getUint16(p + 30, true) + dir.getUint16(p + 32, true);
    }
    return out;
  }
  const isZip = async (blob) => blob.size > 22 && new DataView(await blob.slice(0, 4).arrayBuffer()).getUint32(0, false) === 0x504b0304;

  async function start(file) {
    const blob = file.part || file;
    const two = file.packed ? [] : new Uint8Array(await blob.slice(0, 2).arrayBuffer());
    const zipped = two[0] === 0x1f && two[1] === 0x8b;
    const reader = (file.packed || zipped ? slices(blob).pipeThrough(new DecompressionStream(zipped ? 'gzip' : 'deflate-raw')) : slices(blob)).getReader();
    let first = new Uint8Array(0);
    while (first.length < 64) {
      const { value, done } = await reader.read();
      if (done) break;
      const j = new Uint8Array(first.length + value.length); j.set(first); j.set(value, first.length); first = j;
    }
    return { first, zipped, next: async () => { const { value, done } = await reader.read(); return done ? null : value; } };
  }
  function kindOf(u8) {
    if (u8.length >= 4) {
      const m = ((u8[0] << 24) | (u8[1] << 16) | (u8[2] << 8) | u8[3]) >>> 0;
      if ([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a].includes(m)) return 'capture';
    }
    return /^[\s\ufeff]*\{/.test(new TextDecoder().decode(u8.subarray(0, 64))) ? 'lines' : null;
  }

  async function open(files, onProgress) {
    const log = Log.createReader(), records = [], processes = [];
    let cap = null, capName = null;
    const got = { capture: null, records: [], logs: [], skipped: [] };
    const all = [];
    for (const f of files) if (await isZip(f)) all.push(...await unzip(f)); else all.push(f);
    for (const file of all) {
      if (/(^|\/)about\.json$/.test(file.name)) continue;   // strayagent-collect's note about itself
      const s = await start(file), kind = kindOf(s.first);
      if (kind === 'capture') {
        if (cap) throw new Error('Open one capture at a time (' + capName + ' and ' + file.name + ' are both captures)');
        capName = got.capture = file.name;
        const p = createParser({ size: s.zipped ? 0 : file.size, onProgress });
        for (let u8 = s.first; u8; u8 = await s.next()) p.push(u8);
        cap = p.finish();
      } else if (kind === 'lines') {
        const dec = new TextDecoder();
        let rest = '', isOwners = null, isFamily = false, n = 0;
        const line = (l) => {
          if (!l.trim()) return;
          if (isOwners === null) { try { const o = JSON.parse(l); isOwners = Owners.isRecord(o); isFamily = Owners.isProcess(o); } catch (e) { return; } }
          if (isFamily) { try { const p = Owners.readProcess(JSON.parse(l)); if (p) processes.push(p); } catch (e) { /* a line cut short */ } return; }
          if (isOwners) { try { const r = Owners.readRecord(JSON.parse(l)); if (r) records.push(r); } catch (e) { /* a line cut short */ } } else log.line(l);
          n++;
        };
        for (let u8 = s.first; u8; u8 = await s.next()) {
          const t = (rest + dec.decode(u8, { stream: true })).split('\n');
          rest = t.pop();
          t.forEach(line);
          if (onProgress) onProgress(0, n);
        }
        line(rest);
        if (!isFamily) (isOwners ? got.records : got.logs).push(file.name);
      } else got.skipped.push(file.name);
    }
    return { cap, log: log.finish(), records, processes, got };
  }

  const api = { open };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayOpen = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
