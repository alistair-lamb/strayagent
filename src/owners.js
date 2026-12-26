/* strayagent: which program owned each connection. RustNet writes that beside its captures (capture.pcap.connections.jsonl,
 * from --pcap-export) or as an event log (--json-log). Both also name the programs that started it, which is how a curl
 * run by an agent is told apart from one run by you.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const PROTO = { TCP: 6, UDP: 17 };
  const SLACK = 3;   // seconds: RustNet's clock for a connection and the packets' own times differ a little

  const when = (v) => (v && typeof v === 'object' ? v.secs_since_epoch + (v.nanos_since_epoch || 0) / 1e9 : typeof v === 'string' ? Date.parse(v) / 1000 : NaN);
  function hostPort(s) {   // 192.168.1.5:443 or [2001:db8::1]:443
    const m = String(s || '').match(/^\[?(.*?)\]?:(\d+)$/);
    return m ? [m[1], +m[2]] : null;
  }
  // curl.exe is curl. A Mac can show Claude Code under its version number, because that is what its file is called.
  const program = (name, exe) => (name && /^\d+\.\d+\.\d+$/.test(name) && /[\\/]claude[\\/]versions[\\/]/i.test(exe || '') ? 'claude' : name && name.replace(/\.exe$/i, ''));
  const text = (v) => (typeof v === 'string' && v ? v.slice(0, 400) : null);

  function isRecord(o) { return !!o && (('local_addr' in o && 'remote_addr' in o) || (o.event && 'source_ip' in o && 'destination_ip' in o)); }

  function readRecord(o) {
    if (!isRecord(o) || !Object.hasOwn(PROTO, o.protocol)) return null;
    let a, b, t0, t1;
    if ('local_addr' in o) { a = hostPort(o.local_addr); b = hostPort(o.remote_addr); t0 = when(o.first_seen); t1 = when(o.last_seen); }
    else {
      a = [o.source_ip, +o.source_port]; b = [o.destination_ip, +o.destination_port]; t1 = when(o.timestamp);
      t0 = o.event === 'connection_closed' ? t1 - (o.duration_secs || 0) - 60 : t1;   // closed is written some time after the last packet
    }
    if (!a || !b || !Number.isFinite(t0) || !Number.isFinite(t1)) return null;
    const pid = Number.isFinite(o.pid) && o.pid !== null ? o.pid : null;
    const name = program(text(o.process_name), o.process_executable);
    const anc = o.process_lineage && Array.isArray(o.process_lineage.ancestors) ? o.process_lineage.ancestors.slice(0, 16).map((x) => ({ pid: +x.pid || null, name: program(text(x.name), x.executable) || '?', exe: text(x.executable) })).reverse() : null;   // RustNet lists the oldest first; here the nearest parent comes first
    return {
      proto: PROTO[o.protocol], a, b, t0, t1,
      proc: name || pid ? { name, pid, ppid: +o.process_ppid || null, exe: text(o.process_executable), chain: anc, whole: !!anc && !o.process_lineage.truncated, exact: !/relaxed/.test(o.attribution_match || '') } : null,
    };
  }

  const key = (proto, x, y) => { const a = x[0].toLowerCase() + '|' + x[1], b = y[0].toLowerCase() + '|' + y[1]; return proto + '|' + (a < b ? a + '|' + b : b + '|' + a); };
  const richer = (p, q) => !q || (!!p.chain - !!q.chain || !!p.pid - !!q.pid || !!p.exe - !!q.exe || !!p.name - !!q.name) > 0;

  // Puts each record's program on the sessions with the same addresses and ports at the same time.
  function attach(flows, records) {
    const by = new Map();
    for (const f of flows) {
      const k = key(f.proto, [f.c, f.cp], [f.s, f.sp]);
      if (!by.has(k)) by.set(k, []);
      by.get(k).push(f);
    }
    let used = 0;
    for (const r of records) {
      const fs = by.get(key(r.proto, r.a, r.b));
      if (!fs) continue;
      let hit = false;
      for (const f of fs) {
        if (f.first > r.t1 + SLACK || f.last < r.t0 - SLACK) continue;
        hit = true;
        f.seenByRustnet = true;
        if (r.proc && richer(r.proc, f.proc)) f.proc = r.proc;
      }
      if (hit) used++;
    }
    return used;
  }

  const api = { isRecord, readRecord, attach };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayOwners = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
