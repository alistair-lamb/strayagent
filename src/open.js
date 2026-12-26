/* strayagent opener: works out what was dropped on it (by content, not by name) and reads it piece by piece: one capture,
 * RustNet's connection records, and any number of agent logs, each gzipped or not. Runs in a Web Worker, or on the page.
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
  async function start(blob) {
    const two = new Uint8Array(await blob.slice(0, 2).arrayBuffer());
    const zipped = two[0] === 0x1f && two[1] === 0x8b;
    const reader = (zipped ? slices(blob).pipeThrough(new DecompressionStream('gzip')) : slices(blob)).getReader();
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
    const log = Log.createReader(), records = [];
    let cap = null, capName = null;
    const got = { capture: null, records: [], logs: [], skipped: [] };
    for (const file of files) {
      const s = await start(file), kind = kindOf(s.first);
      if (kind === 'capture') {
        if (cap) throw new Error('Open one capture at a time (' + capName + ' and ' + file.name + ' are both captures)');
        capName = got.capture = file.name;
        const p = createParser({ size: s.zipped ? 0 : file.size, onProgress });
        for (let u8 = s.first; u8; u8 = await s.next()) p.push(u8);
        cap = p.finish();
      } else if (kind === 'lines') {
        const dec = new TextDecoder();
        let rest = '', isOwners = null, n = 0;
        const line = (l) => {
          if (!l.trim()) return;
          if (isOwners === null) { try { isOwners = Owners.isRecord(JSON.parse(l)); } catch (e) { return; } }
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
        (isOwners ? got.records : got.logs).push(file.name);
      } else got.skipped.push(file.name);
    }
    return { cap, log: log.finish(), records, got };
  }

  const api = { open };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayOpen = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
