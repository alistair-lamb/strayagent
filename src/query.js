/* strayagent's filter: terms that must all hold. host:*.example  program:node  call:npm*  is:unexplained  tag:raw-ip  score>=40
 * sent>10k  port:443  ip:203.0.113.0/24 is not supported, use ip:203.0.113.*   !term leaves things out. Bare words look everywhere.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const FIELDS = { host: 1, ip: 1, port: 1, program: 1, call: 1, is: 1, tag: 1 }, NUMBERS = { score: 1, sent: 1, received: 1, port: 1 };
  const ALIAS = { prog: 'program', process: 'program', proc: 'program', label: 'is', tool: 'call', recv: 'received', dport: 'port' };
  const size = (s) => { const m = String(s).match(/^([\d.]+)\s*([kmg]?)b?$/i); return m ? +m[1] * ({ k: 1e3, m: 1e6, g: 1e9 }[m[2].toLowerCase()] || 1) : NaN; };
  const glob = (p, loose) => new RegExp((loose ? '' : '^') + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + (loose ? '' : '$'), 'i');

  function parse(text) {
    const terms = [];
    for (const m of String(text || '').matchAll(/(!|-(?=\w+:))?(?:([a-z]+)(:|>=|<=|>|<|=))?("[^"]*"|\S+)/gi)) {
      const not = !!m[1], val = m[4].replace(/^"|"$/g, '');
      let field = m[2] && m[2].toLowerCase();
      if (field && Object.hasOwn(ALIAS, field)) field = ALIAS[field];
      if (field && /[<>=]/.test(m[3])) {
        if (!Object.hasOwn(NUMBERS, field)) throw new Error('"' + m[2] + '" can\'t be compared');
        const n = size(val);
        if (Number.isNaN(n)) throw new Error('"' + val + '" isn\'t a number');
        terms.push({ not, field, op: m[3], n });
      } else if (field && Object.hasOwn(FIELDS, field)) terms.push({ not, field, res: val.split(',').map((v) => glob(v)) });
      else if (field && !/^\/\//.test(m[4])) throw new Error('Unknown field "' + m[2] + '"');
      else terms.push({ not, word: glob(m[0].replace(/^!/, '').replace(/^"|"$/g, ''), true) });
    }
    return terms;
  }
  const cmp = { '>': (a, b) => a > b, '<': (a, b) => a < b, '>=': (a, b) => a >= b, '<=': (a, b) => a <= b, '=': (a, b) => a === b };
  // calls: the log's calls, so a term can look at what a matched call was
  function compile(text) {
    const terms = parse(text);
    const values = (c, f) => ({
      host: () => [c.host].concat(c.named), ip: () => [c.ip], port: () => [String(c.port)], program: () => [(c.proc && c.proc.name) || 'unknown'],
      call: () => (c.call ? [c.call.label, c.call.tool].concat(c.call.subs || [], c.call.programs) : []), is: () => [c.label, c.level], tag: () => c.tags.map((t) => t.tag),
    }[f]());
    return (c) => terms.every((t) => {
      let ok;
      if (t.op) ok = cmp[t.op]({ score: c.score, sent: c.up, received: c.down, port: c.port }[t.field], t.n);
      else if (t.word) ok = ['host', 'ip', 'program', 'call', 'is', 'tag'].some((f) => values(c, f).some((v) => t.word.test(v)));
      else ok = values(c, t.field).some((v) => t.res.some((re) => re.test(v)));
      return ok !== t.not;
    });
  }
  const api = { compile };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayQuery = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
