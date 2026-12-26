  /* The map: what the agent logged -> the program that connected -> where it went. The left column comes from the agent's
   * own log, the other two from the capture, so a line that starts at "Nothing in the log" is the thing to look at. */
  const ICON = {   // drawn on a 20 x 20 grid
    command: 'M3 5l5 5-5 5M10 16h7', web: 'M10 2.5a7.5 7.5 0 1 0 0 15a7.5 7.5 0 0 0 0-15M2.8 10h14.4M10 2.5c-5 5-5 10 0 15M10 2.5c5 5 5 10 0 15', mcp: 'M7 3v5M13 3v5M4.5 8h11v2.5a5.5 5.5 0 0 1-11 0zM10 16v2.5',
    none: 'M10 2.5a7.5 7.5 0 1 0 0 15a7.5 7.5 0 0 0 0-15M7.8 7.8a2.3 2.3 0 1 1 3.2 2.2c-.7.4-1 .8-1 1.6M10 14.2v.1', self: 'M10 2.5l1.8 5.7 5.7 1.8-5.7 1.8L10 17.5l-1.8-5.7L2.5 10l5.7-1.8z', key: 'M7 8.5a3.8 3.8 0 1 0 0 7.6a3.8 3.8 0 0 0 0-7.6M9.8 9.6L17 2.8M14 5.6l2.4 2.4',
    program: 'M3 4h14v12H3zM3 7.5h14', host: 'M3.5 4h13v5h-13zM3.5 11h13v5h-13zM6.3 6.5h.1M6.3 13.5h.1', address: 'M10 17.5s5.5-5 5.5-9.3a5.5 5.5 0 0 0-11 0c0 4.300 5.500 9.300 5.500 9.300M10 6.300a1.900 1.900 0 1 0 0 3.800a1.900 1.900 0 0 0 0-3.800', lookup: 'M9 3a6 6 0 1 0 0 12a6 6 0 0 0 0-12M13.400 13.400L17.500 17.500', gone: 'M4 4l12 12M16 4L4 16', more: 'M4.500 10h.1M10 10h.1M15.500 10h.1',
  };
  const NODE_H = 46, GAP = 12, TOP = 48;
  const map = d3.select('#map');
  let nodesByKey = new Map();
  const cut = (s, px, each) => { const n = Math.max(4, Math.floor(px / each)); return s.length > n ? (/\./.test(s) && !/\s/.test(s) ? s.slice(0, Math.ceil(n / 2) - 1) + '…' + s.slice(-(Math.floor(n / 2))) : s.slice(0, n - 1) + '…') : s; };
  const looksIP = (h) => /^\d+(\.\d+){3}$/.test(h) || h.includes(':');

  function graph() {
    const nodes = new Map(), links = new Map();
    const node = (col, key, o) => { const k = col + '|' + key; let n = nodes.get(k); if (!n) { n = Object.assign({ k, col, groups: new Set(), order: nodes.size }, o); nodes.set(k, n); } return n; };
    const link = (a, b, g, w, o) => { const k = a.k + '>' + b.k + (o ? o.dash : ''); let l = links.get(k); if (!l) { l = Object.assign({ k, a, b, groups: new Set(), w: 0, hot: false, c: colour(g) }, o); links.set(k, l); } l.groups.add(g.key); l.w += w; if (flagged(g)) { l.hot = true; l.c = 'var(--warn)'; } };
    // quiet rows fold together: every other program's hosts, and matched hosts past the first dozen
    const plain = V.groups.filter((g) => g.label === 'matched' && !flagged(g));
    const folded = new Set(!S.more && plain.length > 13 ? plain.slice(12) : []);
    for (const g of V.groups) {
      const hot = flagged(g), c = colour(g), w = S.width === 'up' ? g.up : g.up + g.down, cls = hot ? 'hot' : g.label;
      const right = g.label === 'other' ? node('c', 'other|' + g.program, { icon: 'more', name: 'Its own hosts', c }) : folded.has(g) ? node('c', 'more', { icon: 'more', name: plural(folded.size, 'more host'), c, act: 'more' })
        : node('c', g.host + '|' + cls, { icon: g.how === 'lookup' ? 'lookup' : looksIP(g.host) ? 'address' : 'host', name: g.how === 'local' ? 'This machine' : g.host, mono: g.how !== 'lookup' && g.how !== 'local', c, hot });
      const mid = node('b', (g.program || '?') + '|' + cls, { icon: g.program ? 'program' : 'none', name: g.program || 'Program unknown', mono: !!g.program, c, hot, dashed: !g.program });
      const lefts = [];
      if (g.calls.size) for (const k of g.calls) lefts.push([node('a', 'call|' + k.label + '|' + cls, { icon: k.kind === 'web' ? 'web' : k.kind === 'mcp' ? 'mcp' : 'command', name: k.label, c, hot, calls: new Set() }), k]);
      else lefts.push([g.label === 'unexplained' ? node('a', 'none', { icon: 'none', name: 'Nothing in the log', sub: 'no call accounts for these', c: 'var(--warn)', hot: true, dashed: true })
        : g.label === 'expected' ? node('a', 'self', { icon: 'self', name: 'The agent itself', sub: 'its provider, name lookups', c }) : g.label === 'app' ? node('a', 'app', { icon: 'program', name: 'The desktop app', sub: 'not the agent', c }) : g.label === 'other' ? node('a', 'other', { icon: 'more', name: 'Not the agent', sub: 'other programs', c }) : node('a', 'unsure', { icon: 'none', name: 'Can\'t tell', sub: 'no claim made', c, dashed: true })]);
      for (const [n, k] of lefts) { if (k) n.calls.add(k); n.groups.add(g.key); link(n, mid, g, w / lefts.length); }
      mid.groups.add(g.key); right.groups.add(g.key);
      right.score = Math.max(right.score || 0, g.score);
      link(mid, right, g, w);
      for (const t of g.tags) if (t.call !== null && /secret|env-then/.test(t.tag) && D.log.calls[t.call].secrets.length) {
        const k = D.log.calls[t.call], s = k.secrets[0];
        const n = node('a', 'key|' + s.what, { icon: 'key', name: 'Opened ' + s.what, sub: s.path, c: 'var(--warn)', hot: true, calls: new Set(), lead: true });
        n.calls.add(k); n.groups.add(g.key); link(n, right, g, 0, { dash: true });
      }
    }
    if (V.notSeen.length) node('a', 'gone', { icon: 'gone', name: plural(V.notSeen.length, 'call') + ' never connected', sub: V.notSeen.flatMap((x) => x.hosts).slice(0, 3).join(', '), c: 'var(--quiet)', dashed: true, gone: true });
    const sub = (n) => {
      if (n.sub) return n.sub;
      const gs = Array.from(n.groups, (k) => V.byKey.get(k)), cs = gs.flatMap((g) => g.conns);
      if (n.calls) return plural(n.calls.size, 'call') + (n.calls.size === 1 ? ' at ' + clock(Array.from(n.calls)[0].t0) : '');
      if (n.col === 'b') return plural(cs.length, 'connection');
      return '↑ ' + bytes(d3.sum(gs, (g) => g.up)) + '  ↓ ' + bytes(d3.sum(gs, (g) => g.down)) + (cs.length > 1 ? '  ·  ' + num(cs.length) + '×' : '');
    };
    for (const n of nodes.values()) n.sub = sub(n);
    return { nodes: Array.from(nodes.values()), links: Array.from(links.values()) };
  }

  function layout(g, W) {
    const pad = 16, nw = Math.max(150, Math.min(250, (W - 2 * pad) * .27)), x = { a: pad, b: Math.round(W / 2 - nw * .42), c: W - pad - nw };
    const width = { a: nw, b: Math.round(nw * .84), c: nw };
    const cols = { a: [], b: [], c: [] };
    for (const n of g.nodes) { n.x = x[n.col]; n.w = width[n.col]; cols[n.col].push(n); }
    const rank = (n) => (n.hot ? 0 : n.act ? 3 : /unsure/.test(n.c) ? 1 : n.c === 'var(--ok)' ? 2 : n.c === 'var(--app)' ? 5 : n.c === 'var(--quiet)' && n.icon === 'more' ? 6 : 4);
    cols.c.sort((p, q) => rank(p) - rank(q) || (q.score || 0) - (p.score || 0) || p.order - q.order);
    const near = new Map(g.nodes.map((n) => [n, []]));
    for (const l of g.links) { near.get(l.a).push(l.b); near.get(l.b).push(l.a); }
    const stack = (list) => { let y = TOP; for (const n of list) { n.y = y; y += NODE_H + GAP; } };
    // each column's nodes sit near what they connect to, pushed down only as far as they must be
    const settle = (list, toward) => {
      for (const n of list) { const v = near.get(n).filter((m) => m.col === toward); n.want = n.gone ? 1e9 : v.length ? d3.mean(v, (m) => m.y) : (d3.mean(near.get(n), (m) => m.y) ?? 1e8) - (n.lead ? 20 : 0); }
      list.sort((p, q) => rank(p) - rank(q) || p.want - q.want || p.order - q.order);
      let y = TOP;
      list.forEach((n, i) => { const left = list.length - i; n.y = Math.max(y, Math.min(n.want, TOP + Math.max(0, tall - left) * (NODE_H + GAP))); y = n.y + NODE_H + GAP; });
    };
    const tall = Math.max(cols.a.length, cols.b.length, cols.c.length);
    stack(cols.c); settle(cols.b, 'c'); settle(cols.a, 'b');
    return Math.max(...g.nodes.map((n) => n.y + NODE_H), TOP) + 20;
  }

  function drawMap() {
    const box = $('#chart'), W = Math.max(620, box.clientWidth), g = graph();
    map.selectAll('*').remove();
    nodesByKey = new Map(g.nodes.map((n) => [n.k, n]));
    if (!g.nodes.length) {
      map.attr('width', W).attr('height', 200).append('text').attr('class', 'col').attr('x', W / 2).attr('y', 100).attr('text-anchor', 'middle').text(S.test || cutTo() ? 'No connections match this filter' : 'Nothing is switched on. Use the buttons above.');
      return;
    }
    const H = Math.max(layout(g, W), box.clientHeight - 6);
    map.attr('width', W).attr('height', H).attr('viewBox', '0 0 ' + W + ' ' + H);
    const at = (c) => g.nodes.find((n) => n.col === c) || { x: 16 };
    for (const [c, t, u] of [['a', 'What the agent logged', 'from its log'], ['b', 'Program that connected', 'from the capture'], ['c', 'Where it went', 'from the capture']]) {
      map.append('text').attr('class', 'col').attr('x', at(c).x).attr('y', 22).text(t);
      map.append('text').attr('class', 'col2').attr('x', at(c).x).attr('y', 37).text(u);
    }
    const max = Math.max(1, d3.max(g.links, (l) => l.w)), wide = d3.scaleSqrt().domain([0, max]).range([1.6, 13]);
    // lines share a node's edge without piling onto one point
    for (const side of ['a', 'b']) {
      const by = d3.group(g.links, (l) => l[side]);
      for (const [n, ls] of by) { ls.sort((p, q) => p[side === 'a' ? 'b' : 'a'].y - q[side === 'a' ? 'b' : 'a'].y); const step = Math.min(9, (NODE_H - 14) / ls.length); ls.forEach((l, i) => { l[side + 'y'] = n.y + NODE_H / 2 + (i - (ls.length - 1) / 2) * step; }); }
    }
    const path = (l) => { const x0 = l.a.x + l.a.w, x1 = l.b.x, m = (x0 + x1) / 2; return `M${x0},${l.ay}C${m},${l.ay} ${m},${l.by} ${x1},${l.by}`; };
    const links = map.append('g').selectAll('g').data(g.links.sort((p, q) => p.hot - q.hot)).join('g');
    links.append('path').attr('class', (l) => 'lk' + (l.dash ? ' dash' : '')).attr('d', path).style('--c', (l) => l.c).attr('stroke-width', (l) => (l.dash ? 1.8 : wide(l.w)));
    links.append('path').attr('class', 'hit').attr('d', path).on('mouseenter', (e, l) => light(l.groups)).on('mousemove', (e, l) => tip(l.dash ? 'Opened before this connection was made' : '<b>' + esc(l.a.name) + '</b> → <b>' + esc(l.b.name) + '</b><br>' + plural(d3.sum(l.groups, (k) => V.byKey.get(k).conns.length), 'connection'), e)).on('mouseleave', () => { tip(); markSelection(); }).on('click', (e, l) => select({ groups: Array.from(l.groups), title: null }));
    const nd = map.append('g').selectAll('g').data(g.nodes).join('g').attr('class', (n) => 'nd' + (n.hot ? ' hot' : '') + (n.dashed ? ' dashed' : '')).attr('transform', (n) => `translate(${n.x},${n.y})`).style('--c', (n) => n.c)
      .attr('tabindex', 0).attr('role', 'button').attr('aria-label', (n) => n.name + ', ' + n.sub);
    nd.append('rect').attr('width', (n) => n.w).attr('height', NODE_H).attr('rx', 10);
    nd.append('path').attr('class', 'ic').attr('transform', 'translate(12,13)').attr('d', (n) => ICON[n.icon]);
    const room = (n) => n.w - 42 - (n.col === 'c' && n.score ? 38 : 8);
    nd.append('text').attr('class', (n) => 'nm' + (n.mono ? ' m' : '')).attr('x', 42).attr('y', 20).text((n) => cut(n.name, room(n), n.mono ? 7.3 : 7));
    nd.append('text').attr('class', 'sb').attr('x', 42).attr('y', 36).text((n) => cut(n.sub, n.w - 50, 5.9));
    const sc = nd.filter((n) => n.col === 'c' && n.score).append('g').attr('class', 'sc').attr('transform', (n) => `translate(${n.w - 38},7)`);
    sc.append('rect').attr('width', 30).attr('height', 17).attr('rx', 8.5); sc.append('text').attr('x', 15).attr('y', 12.500).attr('text-anchor', 'middle').text((n) => n.score);
    nd.on('mouseenter', (e, n) => light(n.groups)).on('mousemove', (e, n) => tip(nodeTip(n), e)).on('mouseleave', () => { tip(); markSelection(); }).on('click', (e, n) => pickNode(n)).on('keydown', (e, n) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pickNode(n); } });
    // when each node and line first and last does something, for playing the session back
    const times = (groups, calls) => (calls ? Array.from(calls, (c) => [c.t0, c.t1]) : Array.from(groups).flatMap((k) => V.byKey.get(k).conns.map((c) => [c.t0, c.t1])));
    for (const n of g.nodes) n.times = times(n.gone ? [] : n.groups, n.gone ? new Set(V.notSeen.map((x) => x.call)) : n.calls);
    for (const l of g.links) l.times = times(l.groups);
    markSelection();
    if (P.t !== null) lightTime();
  }
  const nodeTip = (n) => '<b>' + esc(n.name) + '</b>' + (n.name.length + n.sub.length > 40 ? '<br>' + esc(n.sub) : '');
  function pickNode(n) {
    tip();
    if (n.act === 'more') { S.more = true; drawMap(); return; }
    if (S.sel && S.sel.node === n.k) { select(null); return; }
    select({ node: n.k, groups: Array.from(n.groups), title: n.name, sub: n.sub, gone: n.gone });
  }
  function light(groups) {
    const set = groups && groups.size !== undefined ? groups : new Set(groups || []);
    const on = (x) => { for (const k of x.groups) if (set.has(k)) return true; return false; };
    map.classed('dim', !!groups && set.size > 0);
    map.selectAll('.nd').classed('on', on);
    map.selectAll('.lk').classed('on', function () { return on(d3.select(this.parentNode).datum()); });
  }
  function markSelection() { map.selectAll('.nd').classed('sel', (n) => !!S.sel && S.sel.node === n.k); light(S.sel && S.sel.groups && S.sel.groups.length ? S.sel.groups : null); }
