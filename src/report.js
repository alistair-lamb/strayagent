/* strayagent's export: every connection with its label and reasons. Command lines, prompts and file contents stay out.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const iso = (t) => (Number.isFinite(t) ? new Date(t * 1000).toISOString() : null);
  function report(a, r) {
    const call = (c) => (c ? { n: c.i, tool: c.tool, label: c.label, start: iso(c.t0), end: c.open ? null : iso(c.t1) } : null);
    const s = a.summary;
    return {
      strayagent: 'report', version: 1, files: r.got, agents: a.agents,
      log: { start: iso(s.logT0), end: iso(s.logT1), calls: s.calls }, capture: { start: iso(s.capT0), end: iso(s.capT1), connections: s.conns },
      counts: { matched: s.matched, expected: s.expected, unexplained: s.unexplained, unattributed: s.unattributed, app: s.app, other: s.other },
      program_known: { connections: s.withProgram, with_parents: s.withChain, of: s.real },
      connections: a.conns.map((c) => ({
        start: iso(c.t0), end: iso(c.t1), label: c.label, reason: c.how, score: c.score, tags: c.tags.map((t) => t.tag), host: c.host, ip: c.ip, port: c.port, protocol: c.proto === 6 ? 'tcp' : c.proto === 17 ? 'udp' : c.proto,
        bytes_sent: c.up, bytes_received: c.down, program: c.proc ? { name: c.proc.name, pid: c.proc.pid, started_by: c.proc.chain ? c.proc.chain.map((x) => x.name) : null } : null, call: call(c.call),
      })),
      not_seen: a.notSeen.map((x) => ({ hosts: x.hosts, call: call(x.call) })),
      credentials_opened: a.secrets.map((x) => ({ time: iso(x.t), what: x.what, call: x.call.i })),
    };
  }
  const api = { report };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayReport = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
