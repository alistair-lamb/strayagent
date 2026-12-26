  /* The timeline: tool calls on top, connections below, on one clock. Drag for a time window, click a mark to open it. */
  const tl = { svg: d3.select('#tl'), l: 78, r: 16 };
  tl.g = tl.svg.append('g');
  tl.brush = d3.brushX().on('start', (e) => { if (e.sourceEvent && P.slide) pausePlay(); }).on('end', brushed);
  tl.bg = tl.svg.append('g').attr('class', 'brush');

  function drawTimeline(marksOnly) {
    $('#tz').textContent = S.tz === 'utc' ? 'UTC' : 'Local';
    const el = $('#tl'), W = el.clientWidth || 800, H = el.clientHeight || 148, x = (S.tz === 'utc' ? d3.scaleUtc() : d3.scaleTime()).domain([new Date(D.t0 * 1000), new Date(D.t1 * 1000)]).range([tl.l, W - tl.r]);
    const X = (t) => x(new Date(t * 1000)), top = 18, laneH = 9, lanes = 4, mid = top + lanes * laneH + 7, base = H - 24;
    tl.x = x; tl.marks = [];
    const g = tl.g; g.selectAll('*').remove();
    const sel = S.sel, lit = sel && sel.groups ? new Set(sel.groups) : null;
    const span = D.t1 - D.t0;
    g.append('g').attr('class', 'ax').attr('transform', 'translate(0,' + base + ')').call(d3.axisBottom(x).ticks(Math.max(2, Math.floor((W - tl.l) / 110))).tickSizeOuter(0).tickFormat((S.tz === 'utc' ? d3.utcFormat : d3.timeFormat)(span < 900 ? '%H:%M:%S' : span < 86400 ? '%H:%M' : '%m-%d %H:%M')));
    g.append('line').attr('class', 'mid').attr('x1', tl.l).attr('x2', W - tl.r).attr('y1', mid).attr('y2', mid);
    g.append('text').attr('class', 'lane').attr('x', tl.l - 10).attr('y', top + 22).attr('text-anchor', 'end').text('logged');
    g.append('text').attr('class', 'lane').attr('x', tl.l - 10).attr('y', (mid + base) / 2 + 6).attr('text-anchor', 'end').text('connected');
    for (const p of D.log.prompts) { if (p.t < D.t0 || p.t > D.t1) continue; const px = X(p.t); g.append('path').attr('class', 'pr').attr('d', `M${px - 4},4h8l-4,7z`); tl.marks.push({ x0: px - 5, x1: px + 5, y0: 0, y1: 13, tip: 'You asked: ' + esc(StrayMask.mask(p.text).slice(0, 160)) }); }
    const ends = [];
    for (const c of D.log.calls) {
      if (c.t1 < D.t0 || c.t0 > D.t1) continue;
      const x0 = Math.max(tl.l, X(c.t0)), x1 = Math.min(W - tl.r, Math.max(x0 + 3, X(c.t1)));
      let k = ends.findIndex((e) => e <= x0); if (k < 0) k = ends.length < lanes ? ends.length : ends.indexOf(Math.min(...ends)); ends[k] = x1 + 1;
      const y = top + k * laneH, used = !lit || D.a.conns.some((q) => q.call === c && lit.has(q.g.key)) || (sel && sel.call === c.i) || D.a.conns.some((q) => lit.has(q.g.key) && q.tags.some((t) => t.call === c.i));
      g.append('rect').attr('x', x0).attr('y', y).attr('width', x1 - x0).attr('height', laneH - 2).attr('rx', 2).attr('class', used ? null : 'off').style('fill', c.secrets.length ? 'var(--warn)' : c.kind === 'file' || c.kind === 'hosted' || c.kind === 'agent' ? 'var(--quiet)' : 'var(--ok)');
      tl.marks.push({ x0, x1, y0: y - 1, y1: y + laneH, call: c.i, tip: '<b>' + esc(c.label) + '</b> ' + clock(c.t0) + (c.secrets.length ? '<br>opens ' + esc(c.secrets[0].what) : '') });
    }
    const h = d3.scaleLog().domain([200, Math.max(1e5, d3.max(V.line, (c) => c.up + c.down) || 1)]).range([6, base - mid - 5]).clamp(true);
    for (const c of V.line.slice().sort((a, b) => flagged(a) - flagged(b) || a.score - b.score)) {
      const x0 = X(c.t0), w = Math.max(3, Math.min(W - tl.r, X(c.t1)) - x0), hh = h(Math.max(200, c.up + c.down));
      // a tick where it opened, as tall as it was big, and a thin tail for as long as it stayed open
      const cls = (lit && !lit.has(c.g.key)) || (S.win && !P.slide && !(c.t0 <= S.win[1] && c.t1 >= S.win[0])) ? 'off' : null, op = flagged(c) ? 1 : .65;
      if (w > 4) g.append('rect').attr('x', x0).attr('y', mid + 2).attr('width', w).attr('height', 3).attr('class', cls).style('fill', colour(c)).style('fill-opacity', op * .7);
      g.append('rect').attr('x', x0).attr('y', mid + 2).attr('width', 3).attr('height', hh).attr('rx', 1.5).attr('class', cls).style('fill', colour(c)).style('fill-opacity', op);
      tl.marks.push({ x0, x1: x0 + 3, y0: mid, y1: mid + hh + 4, conn: c, tip: '<b>' + esc(c.host) + '</b> ' + clock(c.t0) + '<br>' + LABELS[c.label][0] + ' · ' + esc((c.proc && c.proc.name) || 'program unknown') });
    }
    if (marksOnly !== true) {
      tl.brush.extent([[tl.l, 0], [W - tl.r, base]]);
      tl.quiet = true; tl.bg.call(tl.brush).call(tl.brush.move, S.win ? S.win.map(X) : null); tl.quiet = false;
      tl.bg.on('mousemove', (e) => { const m = hitMark(e); tip(m && !e.buttons ? m.tip : null, e); }).on('mouseleave', () => tip());
    }
    if (P.t !== null) { drawHead(); return; }
    windowLabel();
  }
  function windowLabel() { $('#winlbl').innerHTML = S.win ? '<b>' + clock(S.win[0]) + '</b> to<br><b>' + clock(S.win[1]) + '</b>' : 'Whole session'; }
  function hitMark(e) {
    const [px, py] = d3.pointer(e, $('#tl'));
    let best = null, d = 6;
    for (const m of tl.marks) { if (py < m.y0 - 2 || py > m.y1 + 2) continue; const o = px < m.x0 ? m.x0 - px : px > m.x1 ? px - m.x1 : 0; if (o < d || (o === d && m.conn)) { d = o; best = m; if (!o && m.conn && flagged(m.conn)) break; } }
    return best;
  }
  function brushed(e) {
    if (tl.quiet || !D || !D.a) return;
    const slid = P.slide, back = () => (slid ? render() : drawTimeline());   // the click keeps the window that was there
    stopPlay();
    const s = e.selection;
    if (!s || s[1] - s[0] < 4) {
      const m = e.sourceEvent && hitMark(e.sourceEvent);
      if (m && m.call !== undefined) { back(); select({ call: m.call }); return; }
      if (m && m.conn) { if (S.win && !(m.conn.t0 <= S.win[1] && m.conn.t1 >= S.win[0])) { S.win = null; render(); } else back(); select({ groups: [m.conn.g.key], conn: m.conn.id }); return; }
      if (m) { back(); return; }
      S.win = null;
    } else S.win = s.map((v) => tl.x.invert(v).getTime() / 1000);
    render();
  }
