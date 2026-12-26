  /* What is shown: the filter, the time window and the labels switched on, and the one place that redraws everything. */
  function setQuery(q) {
    S.query = q;
    try { S.test = q.trim() ? StrayQuery.compile(q) : null; $('#qbox').classList.remove('bad'); $('#q').removeAttribute('title'); } catch (e) { $('#qbox').classList.add('bad'); $('#q').title = e.message; return; }
    S.sel = null;
    render();
  }
  // While play slides a time window along, the map shows the whole session and lights up what is inside it.
  const cutTo = () => (P.slide ? null : S.win);
  function compute() {
    const w = cutTo();
    const kept = D.a.conns.filter((c) => !S.test || S.test(c)), base = kept.filter((c) => !w || (c.t0 <= w[1] && c.t1 >= w[0]));
    const counts = d3.rollup(base, (v) => v.length, (c) => c.label);
    const conns = base.filter((c) => S.show.has(c.label) || c.score >= MEDIUM);
    V = { conns, counts, groups: grouped(conns).sort((a, b) => b.score - a.score || a.t0 - b.t0) };
    V.line = kept.filter((c) => S.show.has(c.label) || c.score >= MEDIUM);   // the timeline keeps what is outside the window
    V.byKey = new Map(V.groups.map((g) => [g.key, g]));
    // by size, whoever made them: a label that is switched off still counts
    V.big = grouped(base).sort((a, b) => b.up + b.down - a.up - a.down);
    V.notSeen = D.a.notSeen.filter((x) => (!w || (x.call.t0 <= w[1] && x.call.t1 >= w[0])) && !S.test && S.show.has('matched'));
  }
  function grouped(conns) {
    const groups = new Map();
    for (const c of conns) {
      let g = groups.get(c.g);
      if (!g) { g = { key: c.g.key, label: c.label, how: c.how, program: c.g.program, host: c.g.host, conns: [], calls: new Set(), up: 0, down: 0, score: 0, tags: [], top: c, t0: c.t0 }; groups.set(c.g, g); }
      g.conns.push(c); g.up += c.up; g.down += c.down;
      if (c.call) g.calls.add(c.call);
      if (c.score > g.score) { g.score = c.score; g.tags = c.tags; g.top = c; }
    }
    return Array.from(groups.values());
  }
  function render() {
    stopPlay();
    const ready = !!(D && D.a);
    $('#empty').hidden = ready; $('#chart').hidden = !ready;
    document.querySelector('footer').style.visibility = ready ? '' : 'hidden';
    drawSub(ready);
    const n = ready ? notes() : [];
    $('#note').hidden = !n.length || S.noNote === D;
    if (n.length) $('#note').innerHTML = '<p>' + n[0] + (n.length > 1 ? ' <button class="lnk" data-act="overview">' + plural(n.length - 1, 'more note') + '</button>' : '') + '</p><button data-act="hidenote">Hide</button>';
    if (!ready) { drawEmpty(); $('#detail').innerHTML = helpHTML(); return; }
    compute();
    drawMap(); drawTimeline(); drawPanel();
  }
  function drawSub(ready) {
    const g = D.got, name = [g.capture, ...g.logs].filter(Boolean).join(' + ');
    let h = '<span><b>' + esc(D.demo ? 'Demo session (made up)' : name) + '</b></span>';
    if (ready) {
      const s = D.a.summary, all = d3.rollup(D.a.conns, (v) => v.length, (c) => c.label);
      h += '<span title="' + esc(stamp(D.t0)) + '">' + plural(s.calls, 'tool call') + ' · ' + plural(s.conns, 'connection') + ' · ' + dur(D.t1 - D.t0) + '</span>';
      for (const [k, [label, dot, what]] of Object.entries(LABELS)) if (all.get(k)) h += '<button class="count" data-label="' + k + '" aria-pressed="' + S.show.has(k) + '" style="--dot:' + dot + '" title="' + esc(what) + '. Click to show or hide.">' + '<i></i>' + label + ' <b>' + num(all.get(k)) + '</b></button>';
    }
    $('#sub').innerHTML = h;
  }
  function select(sel) {
    if (P.slide) { stopPlay(true); if (sel && sel.groups && sel.groups.length && !sel.groups.some((k) => V.byKey.has(k))) { S.win = null; render(); } }
    if (P.on) pausePlay(); else if (P.t !== null && sel) stopPlay(true);
    S.sel = sel; drawPanel(); markSelection(); drawTimeline(true); $('#detail').scrollTop = 0;
  }
