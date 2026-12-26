  /* Play: the session again from the start. The map stays where it is; what hasn't happened yet is faint, and what is
   * happening is bright. A time window plays by itself. */
  function lightTime() {
    const t = P.t, trail = P.span / 60;
    const mark = (sel) => sel.classed('later', (x) => !x.times.some((r) => r[0] <= t)).classed('now', (x) => x.times.some((r) => r[0] <= t && t <= Math.max(r[1], r[0] + trail)));
    map.classed('playing', true);
    mark(map.selectAll('.nd'));
    map.selectAll('.lk').each(function () { const l = d3.select(this.parentNode).datum(); d3.select(this).classed('later', !l.times.some((r) => r[0] <= t)).classed('now', l.times.some((r) => r[0] <= t && t <= Math.max(Math.min(r[1], r[0] + 3 * trail), r[0] + trail))); });
  }
  function drawHead() {
    const el = $('#tl'), H = (el.clientHeight || 148) - 24, W = el.clientWidth || 800, x = tl.x(new Date(P.t * 1000));
    tl.g.selectAll('.head,.ahead').remove();
    tl.g.append('rect').attr('class', 'ahead').attr('x', x).attr('y', 0).attr('width', Math.max(0, W - tl.r + 4 - x)).attr('height', H);
    tl.g.append('line').attr('class', 'head').attr('x1', x).attr('x2', x).attr('y1', 0).attr('y2', H);
    $('#winlbl').innerHTML = '<b>' + clock(P.t) + '</b><br>' + dur(P.t - P.a) + ' in';
  }
  function playButton() {
    const b = $('#play');
    b.innerHTML = P.on ? '<svg viewBox="0 0 16 16"><path d="M3.500 2h3v12h-3zM9.500 2h3v12h-3z"/></svg>' : '<svg viewBox="0 0 16 16"><path d="M4 1.800v12.400L14 8z"/></svg>';
    b.setAttribute('aria-label', P.on ? 'Pause' : 'Play the session'); b.title = (P.on ? 'Pause' : 'Play the session') + ' (space)';
  }
  function togglePlay() {
    if (!D || !D.a) return;
    if (P.on) { pausePlay(); return; }
    if (P.t === null) {
      if (S.sel) { S.sel = null; drawPanel(); markSelection(); drawTimeline(true); }
      [P.a, P.b] = S.win || [D.t0, D.t1]; P.span = Math.max(1, P.b - P.a); P.t = P.a;
    }
    P.on = true; P.last = 0; playButton();
    P.raf = requestAnimationFrame(step);
  }
  const PLAY_MS = 24000;   // one pass, however long the session
  function step(now) {
    if (!P.on) return;
    if (P.last) P.t += (now - P.last) / PLAY_MS * P.span;
    P.last = now;
    if (P.t >= P.b) { stopPlay(true); return; }
    lightTime(); drawHead();
    P.raf = requestAnimationFrame(step);
  }
  function pausePlay() { P.on = false; cancelAnimationFrame(P.raf); playButton(); }
  function stopPlay(redraw) {
    if (P.t === null) return;
    P.on = false; P.t = null; cancelAnimationFrame(P.raf); playButton();
    map.classed('playing', false).selectAll('.later,.now').classed('later', false).classed('now', false);
    if (redraw) drawTimeline(true);
  }
