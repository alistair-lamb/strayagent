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
  // So can Linux, and the desktop app adds a build number when it runs Claude Code inside WSL or over SSH.
  const program = (name, exe) => (name && /^\d+\.\d+\.\d+(-\w+)?$/.test(name) && /[\\/]claude[\\/](versions|remote[\\/]ccd-cli)[\\/]/i.test(exe || '') ? 'claude' : name && name.replace(/\.exe$/i, ''));
  // macOS cuts a program's name off at 16 letters. The path has the whole one: ".../Google Chrome for Testing Helper".
  const whole = (name, exe) => {
    if (!name || name.length < 15 || !exe) return name;
    const file = exe.split(/[\\/]/).pop().replace(/ \([^)]*\)$/, '');
    return file.length > name.length && file.startsWith(name) ? file : name;
  };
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
    const name = program(whole(text(o.process_name), text(o.process_executable)), o.process_executable);
    const anc = o.process_lineage && Array.isArray(o.process_lineage.ancestors) ? o.process_lineage.ancestors.slice(0, 16).map((x) => ({ pid: +x.pid || null, name: program(text(x.name), x.executable) || '?', exe: text(x.executable) })).reverse() : null;   // RustNet lists the oldest first; here the nearest parent comes first
    return {
      proto: PROTO[o.protocol], a, b, t0, t1,
      raw: text(o.process_name), rawParent: anc && anc.length ? text(o.process_lineage.ancestors[anc.length - 1].name) : null, fromProc: /^procfs/.test(o.attribution_match || ''),
      proc: name || pid ? { name, pid, ppid: +o.process_ppid || null, exe: text(o.process_executable), chain: anc, whole: !!anc && !o.process_lineage.truncated, exact: !/relaxed/.test(o.attribution_match || '') } : null,
    };
  }

  // strayagent-collect's own list of what started what, one process per line. RustNet can't always say: a quick program
  // is over before it looks.
  const isProcess = (o) => !!o && 'strayagent_process' in o;
  function readProcess(o) {
    const t0 = when(o.seen), t1 = when(o.gone);
    return Number.isInteger(o.pid) && Number.isFinite(t0) && Number.isFinite(t1) ? { pid: o.pid, ppid: +o.ppid || null, name: program(text(o.name)) || '?', raw: text(o.name), t0, t1 } : null;
  }
  // Inside WSL or a container, the kernel tells RustNet one process ID and everything else in there sees another. The two
  // lists then share no IDs at all, so a program is found by its name, its parent's name and the time it connected.
  const cut = (n) => (n || '').slice(0, 15);   // Linux keeps 15 letters
  function translate(records, processes) {
    const named = records.filter((r) => r.proc && r.proc.pid && r.raw && !r.fromProc), ids = new Map();
    for (const p of processes) { if (!ids.has(p.pid)) ids.set(p.pid, []); ids.get(p.pid).push(p); }
    const known = (r) => (ids.get(r.proc.pid) || []).some((p) => cut(p.raw) === cut(r.raw));
    if (!processes.length || new Set(named.map((r) => r.proc.pid)).size < 2 || named.some(known)) return 0;
    const parent = (p) => (ids.get(p.ppid) || []).find((x) => x.t0 <= p.t1 && x.t1 >= p.t0 - 1) || null;
    const line = (p) => { const out = []; for (let x = parent(p); x && out.length < 16 && !out.includes(x); x = parent(x)) out.push(x); return out; };
    let n = 0;
    for (const r of named) {
      const could = processes.filter((p) => cut(p.raw) === cut(r.raw) && p.t0 <= r.t0 + .5 && p.t1 >= r.t0 - .5 && (!r.rawParent || cut((parent(p) || {}).raw) === cut(r.rawParent)));
      const lines = could.map(line), alike = new Set(lines.map((l) => l.map((x) => x.raw).join('|'))).size === 1;
      // these IDs mean nothing next to the others, so none is kept unless it was found
      const base = Object.assign({}, r.proc, { pid: null, ppid: null, chain: r.proc.chain && r.proc.chain.map((x) => Object.assign({}, x, { pid: null })) });
      if (alike) {
        const l = lines[0], only = could.length === 1, old = base.chain || [], top = l[l.length - 1];
        Object.assign(base, { pid: only ? could[0].pid : null, ppid: only ? could[0].ppid : null, whole: !!top && top.pid === 1,
          chain: l.map((x, i) => ({ pid: x.pid, name: old[i] && cut(x.raw) === cut(r.rawParent) && !i ? old[i].name : x.name, exe: old[i] && !i ? old[i].exe : null })) });
        n++;
      }
      r.proc = base;
    }
    return n;
  }
  const AWAY = 5;   // seconds a connection may lie outside the time its process was seen: IDs get reused
  function family(flows, processes) {
    const by = new Map();
    for (const p of processes) { if (!by.has(p.pid)) by.set(p.pid, []); by.get(p.pid).push(p); }
    const find = (pid, t, away) => {
      let best = null, d = away;
      for (const p of by.get(pid) || []) { const x = t < p.t0 ? p.t0 - t : t > p.t1 ? t - p.t1 : 0; if (x <= d && (!best || x < d)) { best = p; d = x; } }
      return best;
    };
    let n = 0;
    for (const f of flows) {
      if (!f.proc || !f.proc.pid || f.proc.whole) continue;
      // RustNet names four parents at most, and an install script can be deeper than that: carry on from where it stopped
      const chain = (f.proc.chain || []).slice(), known = chain.length, last = known ? chain[known - 1].pid : f.proc.pid;
      const me = last && find(last, f.first, AWAY);
      if (!me) continue;
      const met = new Set([f.proc.pid].concat(chain.map((x) => x.pid)));
      let at = me, whole = false;
      while (chain.length < 16) {
        if (!at.ppid) { whole = true; break; }
        const up = met.has(at.ppid) ? null : find(at.ppid, at.t0, AWAY);
        if (!up) break;
        met.add(up.pid); chain.push({ pid: up.pid, name: up.name, exe: null }); at = up;
        if (up.pid === 1) { whole = true; break; }
      }
      if (chain.length === known && !whole) continue;
      f.proc = Object.assign({}, f.proc, { name: f.proc.name || (known ? null : me.name), ppid: f.proc.ppid || (known ? null : me.ppid), chain, whole });
      n++;
    }
    return n;
  }

  const key = (proto, x, y) => { const a = x[0].toLowerCase() + '|' + x[1], b = y[0].toLowerCase() + '|' + y[1]; return proto + '|' + (a < b ? a + '|' + b : b + '|' + a); };
  const richer = (p, q) => !q || (!!p.chain - !!q.chain || !!p.pid - !!q.pid || !!p.exe - !!q.exe || !!p.name - !!q.name) > 0;

  // Puts each record's program on the sessions with the same addresses and ports at the same time.
  // versions: the agent's, from its log. A program called just that is the agent, even when nothing gives its path.
  function attach(flows, records, processes, versions) {
    translate(records, processes || []);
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
    family(flows, processes || []);
    // one with no path takes its full name from the same process, if another of its connections has it
    const full = new Map();
    for (const f of flows) if (f.proc && f.proc.pid && f.proc.name && f.proc.name.length > 16) full.set(f.proc.pid, f.proc.name);
    for (const f of flows) { const n = f.proc && f.proc.name && f.proc.name.length >= 15 && full.get(f.proc.pid); if (n && n !== f.proc.name && n.startsWith(f.proc.name)) f.proc = Object.assign({}, f.proc, { name: n }); }
    const isAgent = (x) => !!x.name && (versions || []).some((v) => v && (x.name === v || (x.name.startsWith(v + '-') && /^\w*$/.test(x.name.slice(v.length + 1)))));
    const rename = (x) => (isAgent(x) ? Object.assign({}, x, { name: 'claude' }) : x);
    if (versions && versions.length) for (const f of flows) if (f.proc) f.proc = Object.assign(rename(f.proc), f.proc.chain ? { chain: f.proc.chain.map(rename) } : null);
    return used;
  }

  const api = { isRecord, readRecord, isProcess, readProcess, attach };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayOwners = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
