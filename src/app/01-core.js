  /* Shared helpers and the state everything else reads: D (what is loaded), S (the view), V (what is shown).
   * One block: build.mjs joins src/app/*.js in name order. */
  const $ = (s) => document.querySelector(s);
  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const num = d3.format(',');
  const plural = (n, w, many) => num(n) + ' ' + (n === 1 ? w : many || w + 's');
  const { HOW, HIGH, MEDIUM } = StrayMatch;
  const recall = (k) => { try { return localStorage.getItem('strayagent-' + k); } catch (e) { return null; } };
  const keep = (k, v) => { try { localStorage.setItem('strayagent-' + k, v); } catch (e) { /* storage unavailable */ } };

  function bytes(v) {
    if (v < 1000) return Math.round(v) + ' B';
    const u = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do { v /= 1000; i++; } while (v >= 1000 && i < u.length - 1);
    return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + ' ' + u[i];
  }
  function dur(s) {
    if (s < 1) return (s * 1000).toFixed(0) + ' ms';
    if (s < 59.5) return s.toFixed(s < 10 ? 1 : 0) + ' s';
    const r = Math.round(s), m = Math.floor(r / 60);
    return m < 60 ? m + 'm ' + String(r % 60).padStart(2, '0') + 's' : Math.floor(m / 60) + 'h ' + String(m % 60).padStart(2, '0') + 'm';
  }
  const FMT = { utc: [d3.utcFormat('%H:%M:%S'), d3.utcFormat('%Y-%m-%d %H:%M:%S')], local: [d3.timeFormat('%H:%M:%S'), d3.timeFormat('%Y-%m-%d %H:%M:%S')] };
  const clock = (t) => FMT[S.tz][0](new Date(t * 1000));
  const stamp = (t) => FMT[S.tz][1](new Date(t * 1000)) + (S.tz === 'utc' ? ' UTC' : '');

  const LABELS = {
    unexplained: ['Unexplained', 'var(--warn)', 'The agent, or something it started, connected here, and nothing in the log accounts for it'],
    matched: ['Matched', 'var(--ok)', 'A tool call accounts for it'],
    expected: ['Expected', 'var(--quiet)', 'The agent talking to its provider, name lookups, and traffic that never left this machine'],
    unattributed: ['Can\'t tell', 'var(--unsure)', 'Nothing says which program made it, or it falls outside the log'],
    app: ['Desktop app', 'var(--app)', 'The app the agent runs in, not the agent: its window, sign-in and updates'],
    other: ['Other programs', 'var(--quiet)', 'Not the agent\'s'],
  };
  const flagged = (x) => x.label === 'unexplained' || x.score >= MEDIUM;
  const colour = (x) => (flagged(x) ? 'var(--warn)' : LABELS[x.label][1]);

  let D = null, V = null, FILES = [];
  const P = { on: false, slide: false, t: null, a: 0, b: 0, span: 1, last: 0, raf: 0 };   // playing the session back
  const S = { tz: recall('tz') === 'local' ? 'local' : 'utc', show: new Set(['unexplained', 'matched', 'expected', 'app', 'unattributed']), query: '', test: null, win: null, sel: null, width: 'up', reveal: false, more: false };

  function toast(msg, ms) {
    const t = $('#toast');
    t.textContent = msg; t.classList.add('on');
    clearTimeout(toast.h); toast.h = setTimeout(() => t.classList.remove('on'), ms || 3200);
  }
  const busy = (title, text) => { $('#busyOv').classList.toggle('on', !!title); if (title) { $('#busyT').textContent = title; $('#busyP').textContent = text || ''; } };
  function tip(html, e) {
    const t = $('#tip');
    if (!html) { t.classList.remove('on'); return; }
    t.innerHTML = html; t.classList.add('on');
    const r = t.getBoundingClientRect(), x = Math.min(innerWidth - r.width - 8, e.clientX + 14), y = e.clientY + 18 + r.height > innerHeight ? e.clientY - r.height - 12 : e.clientY + 18;
    t.style.left = Math.max(8, x) + 'px'; t.style.top = y + 'px';
  }
