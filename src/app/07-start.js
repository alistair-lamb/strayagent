  /* Buttons, keys, dropping files, export, and the start. */
  $('#theme').addEventListener('click', () => { const dark = getComputedStyle(document.documentElement).colorScheme.trim() === 'dark' || (!document.documentElement.dataset.theme && matchMedia('(prefers-color-scheme:dark)').matches); document.documentElement.dataset.theme = dark ? 'light' : 'dark'; keep('theme', dark ? 'light' : 'dark'); });
  if (/^(light|dark)$/.test(recall('theme') || '')) document.documentElement.dataset.theme = recall('theme');
  $('#open').addEventListener('click', () => $('#file').click());
  $('#file').addEventListener('change', (e) => { const f = Array.from(e.target.files); e.target.value = ''; addFiles(f); });
  let typing;
  $('#q').addEventListener('input', (e) => { clearTimeout(typing); typing = setTimeout(() => D && D.a && setQuery(e.target.value), 250); });
  $('#qclear').addEventListener('click', () => { $('#q').value = ''; S.win = null; if (D && D.a) setQuery(''); });
  $('#help').addEventListener('click', () => { if (D && D.a) select({ help: true }); });
  $('#width').addEventListener('click', (e) => { const b = e.target.closest('button'); if (!b) return; S.width = b.dataset.v; for (const x of $('#width').children) x.setAttribute('aria-pressed', x === b); if (D && D.a) drawMap(); });
  $('#tz').addEventListener('click', () => { S.tz = S.tz === 'utc' ? 'local' : 'utc'; keep('tz', S.tz); render(); });
  $('#sub').addEventListener('click', (e) => { const b = e.target.closest('[data-label]'); if (!b) return; const k = b.dataset.label; if (S.show.has(k)) S.show.delete(k); else S.show.add(k); render(); });
  document.addEventListener('click', (e) => {
    if (!e.target.closest('.menu')) $('#exportPop').classList.remove('on');
    const b = e.target.closest('[data-act],[data-big],[data-g],[data-call],[data-conn]');
    if (!b || !D) return;
    const a = b.dataset;
    if (a.act === 'big') { select({ big: true }); return; }
    if (a.big !== undefined) {   // it may be one that is switched off on the map
      const g = V.big.find((x) => x.key === a.big);
      if (g && !V.byKey.has(g.key)) { S.show.add(g.label); render(); }
      select({ groups: [a.big] }); return;
    }
    if (a.act === 'overview') select(null);
    else if (a.act === 'demo') openDemo();
    else if (a.act === 'hidenote') { S.noNote = D; $('#note').hidden = true; }
    else if (a.act === 'reveal') { S.reveal = !S.reveal; drawPanel(); }
    else if (a.g) select({ groups: [a.g] });
    else if (a.call) select({ call: +a.call });
    else if (a.conn) select({ groups: S.sel.groups, conn: +a.conn });
  });
  $('#exportBtn').addEventListener('click', () => $('#exportPop').classList.toggle('on'));
  function findings() {
    const s = D.a.summary, out = ['strayagent: ' + (D.demo ? 'demo session' : [D.got.capture, ...D.got.logs].join(' + ')), s.calls + ' tool calls, ' + s.conns + ' connections: ' + s.matched + ' matched, ' + s.expected + ' expected, ' + s.unexplained + ' unexplained, ' + s.unattributed + ' unattributed, ' + (s.app ? s.app + ' from the desktop app, ' : '') + s.other + ' from other programs.', ''];
    for (const g of D.a.groups.filter((x) => x.score > 0)) { out.push('[' + g.score + '] ' + (g.program || 'unknown program') + ' -> ' + g.host + (g.host === Array.from(g.ips)[0] ? '' : ' (' + Array.from(g.ips).slice(0, 3).join(', ') + ')') + ' port ' + Array.from(g.ports).join(', ') + ', ' + plural(g.conns.length, 'connection') + ', first ' + new Date(g.t0 * 1000).toISOString() + ', sent ' + bytes(g.up)); for (const t of g.tags) out.push('  +' + t.points + ' ' + t.why); }
    return out.join('\n');
  }
  function save(name, text) { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); }
  async function copy(text) {
    try { await navigator.clipboard.writeText(text); } catch (e) { const t = document.createElement('textarea'); t.value = text; document.body.append(t); t.select(); const ok = document.execCommand('copy'); t.remove(); if (!ok) { toast('This browser won\'t let the page copy'); return; } }
    toast('Copied');
  }
  $('#exportPop').addEventListener('click', (e) => {
    const b = e.target.closest('[data-x]');
    if (!b) return;
    $('#exportPop').classList.remove('on');
    if (!D || !D.a) { toast('Open a capture and a log first'); return; }
    if (b.dataset.x === 'copy') copy(findings()); else save('strayagent-report.json', JSON.stringify(StrayReport.report(D.a, { got: D.got }), null, 2));
  });
  let drags = 0;
  const hasFiles = (e) => e.dataTransfer && Array.from(e.dataTransfer.types).includes('Files');
  addEventListener('dragenter', (e) => { if (hasFiles(e)) { drags++; $('#dropOv').classList.add('on'); } });
  addEventListener('dragleave', (e) => { if (hasFiles(e) && --drags <= 0) { drags = 0; $('#dropOv').classList.remove('on'); } });
  addEventListener('dragover', (e) => e.preventDefault());
  addEventListener('drop', (e) => { e.preventDefault(); drags = 0; $('#dropOv').classList.remove('on'); if (e.dataTransfer) addFiles(e.dataTransfer.files); });
  $('#play').addEventListener('click', togglePlay);
  addEventListener('keydown', (e) => { if (e.key === ' ' && !e.target.closest('input,button,[role=button],a') && D && D.a) { e.preventDefault(); togglePlay(); } if (e.key === 'Escape' && D && D.a) { $('#exportPop').classList.remove('on'); if (S.sel) select(null); } if (e.key === '/' && !/INPUT|TEXTAREA/.test(document.activeElement.tagName)) { e.preventDefault(); $('#q').focus(); } });
  let sizing;
  addEventListener('resize', () => { clearTimeout(sizing); sizing = setTimeout(() => D && D.a && (drawMap(), drawTimeline()), 120); });
  playButton();
  openDemo();
