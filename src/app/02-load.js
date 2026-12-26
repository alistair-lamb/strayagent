  /* Opening files (in a worker when the browser allows), and what to say when one of the two halves is missing. */
  function readFiles(files, onProg) {
    const src = $('#readers').textContent + '\nself.onmessage=async function(e){if(e.data==="ping"){self.postMessage({type:"pong"});return;}' +
      'try{var r=await StrayOpen.open(e.data,function(p,n){self.postMessage({type:"progress",p:p,n:n})});if(r.cap)delete r.cap.pk;self.postMessage({type:"done",r:r});}' +
      'catch(err){self.postMessage({type:"error",message:String(err&&err.message||err)})}};';
    const here = () => new Promise((res) => setTimeout(res, 30)).then(() => StrayOpen.open(files, onProg));
    let w;
    try { w = new Worker(URL.createObjectURL(new Blob([src], { type: 'text/javascript' }))); } catch (e) { return here(); }
    return new Promise((res, rej) => {
      let ready = false;
      const fallback = setTimeout(() => { if (!ready) { w.terminate(); here().then(res, rej); } }, 2000);
      w.onerror = (e) => { e.preventDefault(); clearTimeout(fallback); w.terminate(); if (!ready) here().then(res, rej); else rej(new Error('The reader crashed')); };
      w.onmessage = (e) => {
        const m = e.data;
        if (m.type === 'pong') { ready = true; clearTimeout(fallback); w.postMessage(files); }
        else if (m.type === 'progress') onProg(m.p, m.n);
        else if (m.type === 'done') { w.terminate(); res(m.r); }
        else { w.terminate(); if (/read/i.test(m.message)) here().then(res, rej); else rej(new Error(m.message)); }
      };
      w.postMessage('ping');
    });
  }
  const isCapture = async (f) => {
    const u = new Uint8Array(await f.slice(0, 4).arrayBuffer());
    if (u[0] === 0x1f && u[1] === 0x8b) return /\.p?cap(ng)?(\.gz)?$/i.test(f.name);
    if (u[0] === 0x50 && u[1] === 0x4b) return true;   // a zip from strayagent-collect has a capture in it
    return ['a1b2c3d4', 'd4c3b2a1', 'a1b23c4d', '4d3cb2a1', '0a0d0d0a'].includes(Array.from(u, (x) => x.toString(16).padStart(2, '0')).join(''));
  };

  // New files join what's open, so the capture and the log can be added one after the other. A new capture, or files
  // dropped on the demo, start again.
  async function addFiles(list, demo) {
    list = Array.from(list);
    if (!list.length) return;
    const newCap = (await Promise.all(list.map(isCapture))).some(Boolean);
    const hadCap = D && D.cap;
    const before = (D && D.demo) || demo ? [] : newCap && hadCap ? [] : FILES;
    const names = new Set(list.map((f) => f.name));
    const files = before.filter((f) => !names.has(f.name)).concat(list);
    busy('Reading ' + (files.length > 1 ? plural(files.length, 'file') : files[0].name), '');
    try {
      const r = await readFiles(files, (p, n) => busy('Reading', num(n) + (p ? ' packets · ' + Math.round(p * 100) + '%' : ' lines')));
      busy(null);
      if (!r.cap && !r.log.calls.length && !r.records.length) throw new Error('there is no capture or agent log in it');
      FILES = files;
      prepare(r, demo);
    } catch (e) { busy(null); toast('Could not open that: ' + e.message, 7000); }
  }

  function prepare(r, demo) {
    S.sel = null; S.win = null; S.reveal = false; S.more = false;
    D = { cap: r.cap, log: r.log, got: r.got, records: r.records.length, demo: !!demo, a: null };
    if (r.cap && r.log.calls.length) {
      D.used = StrayOwners.attach(r.cap.flows, r.records, r.processes, r.log.sessions.filter((s) => s.agent === 'claude-code').map((s) => s.version));
      D.a = StrayMatch.analyze(r.cap, r.log);
      const s = D.a.summary;
      D.t0 = Math.min(s.capT0, s.overlap ? s.logT0 : s.capT0); D.t1 = Math.max(s.capT1, s.overlap ? s.logT1 : s.capT1);
      if (s.overlap && s.capT1 > s.capT0) { D.t0 = Math.max(D.t0, s.capT0 - 60); D.t1 = Math.min(D.t1, s.capT1 + 60); }
    }
    S.show = new Set(['unexplained', 'matched', 'expected', 'app', 'unattributed']);
    render();
  }
  async function openDemo() {
    const files = await Promise.all(JSON.parse($('#demo-data').textContent || '[]').map(async ([name, b64]) => new File([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))], name)));
    if (files.length) await addFiles(files, true);
    else { D = { got: { records: [], logs: [], skipped: [] }, log: { calls: [] }, records: 0 }; render(); }
  }

  const RECORD = 'sudo rustnet --pcap-export agent.pcap';
  function drawEmpty() {
    const g = D.got, line = (ok, yes, no) => '<li>' + (ok ? '<span class="ok">✓ ' + yes + '</span>' : '<span class="no">Still needed:</span> ' + no) + '</li>';
    $('#empty').innerHTML = '<div class="card"><h2>' + (g.capture || g.logs.length || g.records.length ? 'One more thing to open' : 'Open a capture and the agent\'s log') + '</h2><ul>' +
      line(g.capture, 'Capture: ' + esc(g.capture), 'a capture from the same time. <code>' + RECORD + '</code> makes one.') +
      line(D.log.calls.length, 'Agent log: ' + plural(D.log.calls.length, 'tool call'), (g.logs.length ? esc(g.logs.join(', ')) + ' has no tool calls in it. Try another one from ' : 'the agent\'s log. Claude Code keeps them in ') + '<code>~/.claude/projects</code>') +
      line(g.records.length, 'Program names: ' + esc(g.records.join(', ')), 'the <code>agent.pcap.connections.jsonl</code> file RustNet writes beside the capture. It says which program made each connection.') +
      '</ul><p><code>strayagent-collect</code> records all of this into one file you can drop here. Or drop them in separately. Nothing leaves this browser.</p><button class="lnk" data-act="demo">Show the demo instead</button></div>';
  }

  // What the page can't know about these files, most important first.
  function notes() {
    const s = D.a.summary, out = [], bare = !s.withProgram;
    if (!s.overlap) out.push('The log and the capture don\'t cover the same time, so nothing can be matched. The log runs ' + stamp(s.logT0) + ' to ' + clock(s.logT1) + ', the capture ' + stamp(s.capT0) + ' to ' + clock(s.capT1) + '.');
    else if (bare) out.push('These files don\'t say which program made each connection, so anything the agent\'s calls don\'t name is only "Can\'t tell". Add the <code>.connections.jsonl</code> file RustNet writes beside its capture.');
    else {
      if (s.wsl) out.push('The agent ran inside WSL, and this was recorded from Windows, which can\'t see which program in WSL made a connection. ' + num(s.real - s.withProgram) + ' of ' + num(s.real) + ' connections have no program. Run the Linux <code>strayagent-collect</code> inside WSL instead.');
      else if (s.real > 4 && s.withProgram / s.real < .7) out.push('RustNet couldn\'t name the program for ' + num(s.real - s.withProgram) + ' of ' + num(s.real) + ' connections, usually short-lived ones. It catches those when it can use eBPF, which needs root on Linux. If many are missing, try its <code>--no-sandbox</code> option.');
      if (!s.withChain) out.push('The capture names programs, but not what started them, so some can\'t be tied to the agent. The <code>.connections.jsonl</code> file from <code>--pcap-export</code> has that.');
      const early = s.logT0 - s.capT0, late = s.capT1 - s.logT1, part = Math.max(0, s.capT0 - s.logT0);
      if (part > 660) out.push('The capture starts ' + dur(part) + ' into the log. What the agent did before that isn\'t in it.');
      if (late > 300 || early > 300) out.push('The capture runs ' + dur(Math.max(late, early)) + ' ' + (late > early ? 'past the end' : 'before the start') + ' of the log. Connections out there are left as "Can\'t tell".');
    }
    if (D.got.skipped.length) out.push('Not used: ' + esc(D.got.skipped.join(', ')) + '.');
    return out;
  }
