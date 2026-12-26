  /* The panel: what stands out, or the evidence behind whatever is selected. */
  const callText = (c) => (S.reveal ? c.text : StrayMask.mask(c.text));
  const tags = (list) => list.map((t) => '<span class="tag" style="--c:var(--warn)">' + esc(t.tag.replace(/-/g, ' ')) + '</span>').join('');
  const row = (attr, c, a, b, v, extra) => '<button class="row" ' + attr + ' style="--c:' + c + '"><i></i><span><span class="a">' + a + '</span><br><span class="b">' + b + '</span>' + (extra ? '<br>' + extra : '') + '</span><span class="v">' + (v || '') + '</span></button>';
  const groupRow = (g) => row('data-g="' + esc(g.key) + '"', colour(g), esc((g.program || 'unknown') + ' → ' + g.host), plural(g.conns.length, 'connection') + ' · ↑ ' + bytes(g.up) + ' ↓ ' + bytes(g.down) + ' · ' + clock(g.t0), '', (g.score ? '<span class="tag s" style="--c:' + (g.score >= MEDIUM ? 'var(--warn)' : 'var(--faint)') + '">' + g.score + '</span>' : '') + tags(g.tags.filter((t) => t.tag !== 'unexplained')));
  const callRow = (c, note) => row('data-call="' + c.i + '"', c.secrets.length ? 'var(--warn)' : c.kind === 'command' ? 'var(--ok)' : 'var(--quiet)', esc(callText(c).split('\n')[0].slice(0, 110) || c.label), esc(c.tool.replace(/^mcp__/, 'MCP ').replace(/__/g, ' ')) + (c.by === 'subagent' ? ' (subagent)' : c.by === 'you' ? ' (typed by you)' : '') + ' · ' + clock(c.t0) + (c.err ? ' · failed' : '') + (note ? ' · ' + note : ''));

  function drawPanel() {
    const el = $('#detail'), s = S.sel;
    if (!s) el.innerHTML = overviewHTML();
    else if (s.big) el.innerHTML = '<button class="lnk back" data-act="overview">← Overview</button>' + bigHTML();
    else if (s.help) el.innerHTML = '<button class="lnk back" data-act="overview">← Overview</button>' + helpHTML();
    else el.innerHTML = '<button class="lnk back" data-act="overview">← Overview</button>' + (s.gone ? goneHTML() : s.call !== undefined ? callHTML(D.log.calls[s.call]) : s.groups.length === 1 && V.byKey.get(s.groups[0]) ? groupHTML(V.byKey.get(s.groups[0]), s.conn) : manyHTML(s));
  }
  function overviewHTML() {
    const s = D.a.summary, n1 = (k) => V.counts.get(k) || 0, mine = n1('matched') + n1('expected') + n1('unexplained') + n1('unattributed'), hot = V.groups.filter((g) => g.score > 0), n = notes();
    let h = '<h2>' + (hot.some((g) => g.score >= HIGH) ? 'Something here needs a look' : hot.length ? 'A few things to check' : 'Nothing stands out') + '</h2><p class="s2">' + (cutTo() || S.test ? 'In the part you\'re looking at' : 'The whole session') + '</p>';
    h += '<div class="stats"><div><b>' + num(n1('matched') + n1('expected')) + ' of ' + num(mine) + '</b>accounted for</div><div><b>' + num(n1('unexplained')) + '</b>unexplained</div><button data-act="big" title="See what moved the most"><b>' + bytes(d3.sum(V.big, (g) => g.up + g.down)) + '</b>moved by everything on this machine <span class="lnk">Biggest first</span></button></div>';
    if (hot.length) h += '<h3>Worth a look</h3>' + hot.slice(0, 40).map(groupRow).join('');
    const sec = D.a.secrets.filter((x) => x.t > D.t0 - 600 && x.t < D.t1 && (!cutTo() || (x.t >= S.win[0] && x.t <= S.win[1])));
    if (sec.length) h += '<h3>Credentials the agent opened</h3>' + Array.from(new Set(sec.map((x) => x.call))).slice(0, 12).map((c) => callRow(c, esc(c.secrets[0].what))).join('');
    const rest = V.groups.filter((g) => !g.score && g.label !== 'other');
    if (rest.length) h += '<h3>Everything else</h3>' + rest.slice(0, 60).map(groupRow).join('') + (rest.length > 60 ? '<p class="s2">and ' + num(rest.length - 60) + ' more. Filter to narrow it down.</p>' : '');
    h += '<h3>How much to trust this</h3><dl><dt>Program known</dt><dd>' + num(s.withProgram) + ' of ' + num(s.real) + ' connections</dd><dt>What started it</dt><dd>' + num(s.withChain) + ' of ' + num(s.real) + '</dd><dt>Log</dt><dd>' + esc((D.log.sessions.map((x) => x.agent).filter((x, i, a) => a.indexOf(x) === i).join(', '))) + ', ' + plural(D.log.sessions.length, 'session') + (D.log.stats.bad ? ', ' + plural(D.log.stats.bad, 'unreadable line') : '') + '</dd></dl>' + n.map((x) => '<p class="s2">' + x + '</p>').join('');
    return h;
  }
  // every program on the machine, not only the agent, largest first
  function bigHTML() {
    const all = d3.sum(V.big, (g) => g.up + g.down) || 1, list = V.big.slice(0, 50);
    return '<h2>Biggest first</h2><p class="s2">Everything this machine sent and received' + (cutTo() || S.test ? ' in the part you\'re looking at' : '') + ', whichever program did it. ' + bytes(all) + ' in all.</p><div class="big">' +
      list.map((g) => { const n = g.up + g.down, pc = n / all * 100; return row('data-big="' + esc(g.key) + '"', colour(g), esc(g.host), esc(g.program || 'Program unknown') + ' · ' + LABELS[g.label][0] + ' · ' + plural(g.conns.length, 'connection') + '<br>↑ ' + bytes(g.up) + ' ↓ ' + bytes(g.down), bytes(n), '<span class="bar" style="width:' + Math.max(1, pc).toFixed(1) + '%"></span>'); }).join('') +
      '</div>' + (V.big.length > list.length ? '<p class="s2">and ' + num(V.big.length - list.length) + ' smaller. Filter with <code>received&gt;10M</code> or <code>sent&gt;10M</code>.</p>' : '');
  }
  function manyHTML(s) {
    const gs = s.groups.map((k) => V.byKey.get(k)).filter(Boolean).sort((a, b) => b.score - a.score || a.t0 - b.t0);
    if (!gs.length) return '<h2>Not in this view</h2><p class="s2">The filter or time window hides it.</p>';
    const cs = Array.from(new Set(gs.flatMap((g) => Array.from(g.calls))));
    return '<h2>' + esc(s.title || 'Selected') + '</h2>' + (s.sub ? '<p class="s2">' + esc(s.sub) + '</p>' : '') + '<h3>Connections</h3>' + gs.slice(0, 80).map(groupRow).join('') + (cs.length ? '<h3>Calls behind them</h3>' + cs.slice(0, 40).map((c) => callRow(c)).join('') : '');
  }
  function chainHTML(p) {
    if (!p) return 'Unknown. The capture doesn\'t say.';
    const parts = [p].concat(p.chain || []).reverse();
    return '<div class="chain">' + parts.map((x, i) => '<span class="' + (/^claude|^codex|^cursor|^gemini/i.test(x.name || '') ? 'me' : '') + '" title="process ' + esc(x.pid) + (x.exe ? ' · ' + esc(x.exe) : '') + '">' + esc(x.name || 'process ' + x.pid) + '</span>' + (i < parts.length - 1 ? '→' : '')).join('') + '</div>' + (p.chain ? '' : '<span class="s2">What started it isn\'t recorded</span>');
  }
  function groupHTML(g, only) {
    const c = (only !== undefined && g.conns.find((x) => x.id === only)) || g.top, f = c.f;
    let h = '<h2 class="mono">' + esc(g.host) + '</h2><p class="s2">' + LABELS[g.label][0] + ' · ' + plural(g.conns.length, 'connection') + ' · ↑ ' + bytes(g.up) + ' ↓ ' + bytes(g.down) + '</p>';
    if (g.score) h += '<h3>Score ' + c.score + '</h3><dl class="why">' + c.tags.map((t) => '<dt>+' + t.points + '</dt><dd>' + esc(t.why) + (t.call !== null ? ' <button class="lnk" data-call="' + t.call + '">Show the call</button>' : '') + '</dd>').join('') + '</dl>';
    else h += '<h3>Why it\'s ' + esc(LABELS[g.label][0].toLowerCase()) + '</h3><p class="s2">' + esc(HOW[c.how]) + (c.how === 'wrote' ? ': <span class="mono">' + esc(c.detail) + '</span>' : '') + (c.reused ? '. The connection was already open' : '') + '.</p>';
    h += '<h3>Program</h3>' + chainHTML(c.proc);
    if (c.call) h += '<h3>The call</h3>' + callRow(c.call, c.t0 >= c.call.t0 ? 'connected ' + dur(Math.max(0, c.t0 - c.call.t0)) + ' in' : '');
    else if (g.label !== 'expected' && g.label !== 'other' && g.label !== 'app') {
      const near = D.log.calls.filter((k) => c.near.includes(k) || (k.t0 > c.t0 - 60 && k.t0 < c.t0 + 15)).slice(-8);
      h += '<h3>' + (c.near.length ? 'Running at the time, or just before' : 'Nothing was running. Just before it') + '</h3>' + (near.length ? near.map((k) => callRow(k, c.near.includes(k) ? 'running' : k.t0 <= c.t0 ? dur(c.t0 - k.t0) + ' before' : 'after')).join('') : '<p class="s2">No tool calls within a minute.</p>');
    }
    h += '<h3>Connection' + (g.conns.length > 1 ? 's' : '') + '</h3><dl><dt>Address</dt><dd class="mono">' + esc(c.ip) + ' port ' + c.port + (c.proto === 17 ? ' (UDP)' : '') + (c.proxied ? ' through a proxy' : '') + '</dd><dt>Started</dt><dd>' + esc(stamp(c.t0)) + '</dd><dt>Lasted</dt><dd>' + dur(c.t1 - c.t0) + '</dd><dt>Name from</dt><dd>' + (c.proxied ? 'the proxy request' : f.sni ? 'the TLS handshake' : f.http ? 'the web request' : c.named.length ? 'a DNS answer' : 'nowhere: only an address') + '</dd>' + (f.ja4 ? '<dt>JA4</dt><dd class="mono">' + esc(f.ja4) + '</dd>' : '') + '</dl>';
    if (g.conns.length > 1) h += g.conns.slice(0, 60).map((x) => row('data-conn="' + x.id + '"', x === c ? 'var(--accent)' : colour(x), clock(x.t0), '↑ ' + bytes(x.up) + ' ↓ ' + bytes(x.down) + ' · ' + dur(x.t1 - x.t0) + (x.call ? ' · ' + esc(x.call.label) : ''), x.score || '')).join('');
    return h;
  }
  function callHTML(c) {
    const cs = D.a.conns.filter((x) => x.call === c), t = callText(c), hidden = t !== c.text, gone = D.a.notSeen.find((x) => x.call === c);
    const led = D.a.conns.filter((x) => x.tags.some((y) => y.call === c.i && x.call !== c));
    let h = '<h2>' + esc(c.label) + '</h2><p class="s2">' + esc(c.what || (c.kind === 'hosted' ? 'Runs on the provider\'s servers, so it makes no connection here' : c.tool)) + '</p>' + (t ? '<pre>' + esc(t) + '</pre>' : '');
    if (hidden || S.reveal) h += '<button class="lnk" data-act="reveal">' + (S.reveal ? 'Hide passwords and tokens' : 'Show the hidden values') + '</button>';
    h += '<dl><dt>Started</dt><dd>' + esc(stamp(c.t0)) + '</dd><dt>Finished</dt><dd>' + (c.open ? 'Not recorded, or left running in the background' : 'after ' + dur(c.t1 - c.t0) + (c.err ? ', with an error' : '')) + '</dd>' + (c.hosts.length ? '<dt>Names</dt><dd class="mono">' + esc(c.hosts.join(', ')) + '</dd>' : '') + (c.secrets.length ? '<dt>Opens</dt><dd>' + c.secrets.map((s) => esc(s.what) + ' <span class="mono">' + esc(s.path) + '</span>').join('<br>') + '</dd>' : '') + '</dl>';
    if (led.length) h += '<h3>Later connections that count this against them</h3>' + Array.from(new Set(led.map((x) => x.g.key))).map((k) => V.byKey.get(k)).filter(Boolean).map(groupRow).join('');
    if (cs.length) h += '<h3>Its connections</h3>' + Array.from(new Set(cs.map((x) => x.g.key))).map((k) => V.byKey.get(k)).filter(Boolean).map(groupRow).join('');
    else if (gone) h += '<h3>No connection seen</h3><p class="s2">It names ' + esc(gone.hosts.join(', ')) + ', but the capture has no connection there. It may have been blocked, answered from a cache, or run somewhere else.</p>';
    return h;
  }
  const goneHTML = () => '<h2>Named, but never connected</h2><p class="s2">These calls name a host the capture has no connection to. They may have been blocked, answered from a cache, or run somewhere else.</p>' + V.notSeen.map((x) => callRow(x.call, esc(x.hosts.join(', ')))).join('');
  const helpHTML = () => '<h2>How to use this</h2><div class="help"><p>strayagent puts an AI agent\'s own log next to a capture of what the machine did, and looks for connections the log doesn\'t account for.</p>' +
    '<h3>Record a session</h3><p>1. Start RustNet before the agent does anything:</p><pre>' + RECORD + '</pre><p>2. Use the agent as usual, then press q in RustNet.</p><p>3. Open three files here: <code>agent.pcap</code>, <code>agent.pcap.connections.jsonl</code>, and the agent\'s log. Claude Code\'s newest one is:</p><pre>ls -t ~/.claude/projects/*/*.jsonl | head -1</pre><p>For Codex, Cursor and others, use numbat\'s output: <code>numbat scan --agent codex --emit all</code></p>' +
    '<h3>What the labels mean</h3><dl>' + Object.values(LABELS).map(([n, , w]) => '<dt>' + n + '</dt><dd>' + esc(w) + '</dd>').join('') + '</dl><p>Unexplained means "look at this", not "malicious".</p>' +
    '<h3>Filter</h3><dl><dt><code>host:*.example</code></dt><dd>also ip, port, program, call, tag</dd><dt><code>is:unexplained</code></dt><dd>or matched, expected, app, unattributed, other, high, medium</dd><dt><code>score&gt;=40</code></dt><dd>also sent&gt;10k, received&lt;1M</dd><dt><code>!program:claude</code></dt><dd>leaves things out</dd></dl>' +
    '<h3>What it can\'t see</h3><p>Data sent to the AI provider by the agent itself looks normal. So does anything an agent does on its provider\'s servers. DNS is treated as chatter, so data hidden in lookups isn\'t caught here.</p><p><button class="lnk" data-act="demo">Open the demo</button></p><p class="s2">strayagent ' + esc((document.querySelector('meta[name=version]') || {}).content) + ' · Nothing leaves this browser.</p></div>';
