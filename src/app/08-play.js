  /* Play: the session again from the start. The map stays where it is; what hasn't happened yet is faint, and what is
   * happening is bright. With a time window, play slides the window along the session, and what is inside it is lit. */
  function lightTime() {
    const t = P.t, trail = P.span / 60;
    const mark = (sel) => sel.classed('later', (x) => !x.times.some((r) => r[0] <= t)).classed('now', (x) => x.times.some((r) => r[0] <= t && t <= Math.max(r[1], r[0] + trail)));
    map.classed('playing', true);
    if (P.slide) {
      const inside = (x) => x.times.some((r) => r[0] <= S.win[1] && r[1] >= S.win[0]);
      map.selectAll('.nd').classed('later', (x) => !inside(x));
      map.selectAll('.lk').classed('later', function () { return !inside(d3.select(this.parentNode).datum()); });
      return;
    }
    mark(map.selectAll('.nd'));
    map.selectAll('.lk').each(function () { const l = d3.select(this.parentNode).datum(); d3.select(this).classed('later', !l.times.some((r) => r[0] <= t)).classed('now', l.times.some((r) => r[0] <= t && t <= Math.max(Math.min(r[1], r[0] + 3 * trail), r[0] + trail))); });
  }
  function drawHead() {
    if (P.slide) {
      tl.quiet = true; tl.bg.call(tl.brush.move, S.win.map((t) => tl.x(new Date(t * 1000)))); tl.quiet = false;
      windowLabel(); return;
    }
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
    if (P.on) { if (P.slide) stopPlay(true); else pausePlay(); return; }
    if (P.t === null) {
      if (S.sel) { S.sel = null; drawPanel(); markSelection(); drawTimeline(true); }
      const w = S.win ? S.win[1] - S.win[0] : 0, all = D.t1 - D.t0;
      P.a = D.t0; P.b = D.t1; P.span = Math.max(1, all); P.t = P.a;
      if (S.win && w < all * .95) {   // from where it is, or from the start once it has reached the end
        P.slide = true; P.b = D.t1 - w; P.t = S.win[1] < D.t1 - all / 1000 ? S.win[0] : D.t0; S.win = [P.t, P.t + w];
        compute(); drawMap(); drawTimeline(); drawPanel();
      }
    }
    P.on = true; P.last = 0; playButton();
    P.raf = requestAnimationFrame(step);
  }
  const PLAY_MS = 24000;   // one pass, however long the session
  function step(now) {
    if (!P.on) return;
    if (P.last) P.t += (now - P.last) / PLAY_MS * P.span;
    P.last = now;
    if (P.slide) { const w = S.win[1] - S.win[0], t = Math.min(P.t, P.b); S.win = [t, t + w]; }
    if (P.t >= P.b) { stopPlay(true); return; }
    lightTime(); drawHead();
    P.raf = requestAnimationFrame(step);
  }
  function pausePlay() { P.on = false; cancelAnimationFrame(P.raf); playButton(); }
  function stopPlay(redraw) {
    if (P.t === null) return;
    const slid = P.slide;
    P.on = false; P.slide = false; P.t = null; cancelAnimationFrame(P.raf); playButton();
    map.classed('playing', false).selectAll('.later,.now').classed('later', false).classed('now', false);
    if (redraw && slid) render(); else if (redraw) drawTimeline(true);
  }
