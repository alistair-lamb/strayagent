/* strayagent's matcher: lines up what the agent logged with the connections the machine made, and labels each connection.
 *
 *   matched       a tool call accounts for it (c.how says on what grounds)
 *   expected      the agent talking to its own provider, name lookups, or traffic that never left this machine
 *   unexplained   the agent, or something it started, made it, and nothing in the log accounts for it
 *   unattributed  nothing says which program made it, or it falls outside the log, so no claim is made
 *   app           the desktop app the agent runs in, not the agent: its window, sign-in and updates
 *   other         another program's, not the agent's
 *
 * Unexplained means "look at this", never "malicious". Points add up the same way strayflow's do: 60 is high, 40 medium.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';
  const GRACE = 5;           // seconds a command's traffic may trail behind its result
  const EARLY = 0.5;         // clocks inside one machine agree, but log lines are written a moment late
  const SECRET_FOR = 600;    // how long after a credential is read a new destination still counts
  const EDGE = 30;           // connections this close to the log's ends still belong to it
  const HIGH = 60, MEDIUM = 40;
  const POINTS = {
    'unexplained': 15, 'secret-then-send': 45, 'env-then-send': 25, 'sends-a-secret': 45, 'metadata-service': 50,
    'provider-by-another-program': 35, 'raw-ip': 20, 'other-host-than-named': 15, 'nothing-running': 15, 'mostly-upload': 15, 'odd-port': 10,
    'unknown-after-secret': 30, 'install-script': 15,
  };

  // ---------- agents ----------
  const AGENTS = {   // as numbat names them -> the program names they run under, and the hosts they talk to by themselves
    'claude-code': [/^(claude|\d+\.\d+\.\d+$)/i, ['anthropic.com', 'claude.ai', 'claude.com', 'claudeusercontent.com', 'statsig.com', 'statsigapi.net', 'sentry.io', 'datadoghq.com', 'storage.googleapis.com', 'raw.githubusercontent.com']],
    'cowork': [/^claude/i, ['anthropic.com', 'claude.ai', 'claude.com', 'claudeusercontent.com', 'sentry.io', 'statsig.com', 'datadoghq.com']],
    'codex': [/^(codex|chatgpt)/i, ['openai.com', 'chatgpt.com', 'oaistatic.com', 'oaiusercontent.com', 'statsigapi.net']],
    'gemini-cli': [/^gemini/i, ['googleapis.com', 'google.com']],
    'cursor': [/^cursor/i, ['cursor.sh', 'cursor.com', 'cursorapi.com', 'cursor-cdn.com']],
    'copilot': [/^copilot/i, ['githubcopilot.com', 'github.com', 'exp-tas.com']],
    'vscode': [/^code\b/i, ['githubcopilot.com', 'github.com', 'visualstudio.com', 'vscode-cdn.net', 'exp-tas.com', 'microsoft.com']],
    'windsurf': [/^windsurf/i, ['codeium.com', 'windsurf.com']],
  };
  // Hosts an agent uses that are open to anyone: storage, telemetry, code. Fine for the agent itself, but when something it
  // started goes there, that is not "reaching the AI provider".
  const OPEN_TO_ALL = ['statsig.com', 'statsigapi.net', 'sentry.io', 'datadoghq.com', 'googleapis.com', 'google.com', 'raw.githubusercontent.com', 'github.com', 'exp-tas.com', 'visualstudio.com', 'vscode-cdn.net', 'microsoft.com'];
  const AI_ANYWAY = ['generativelanguage.googleapis.com', 'aiplatform.googleapis.com', 'cloudcode-pa.googleapis.com'];
  const isShared = (names) => names.some((n) => OPEN_TO_ALL.some((d) => under(n, d)) && !AI_ANYWAY.some((d) => under(n, d)));
  // Addresses a provider publishes as its own, for connections that were open before recording began and so never said a name.
  // https://platform.claude.com/docs/en/api/ip-addresses, December 2026
  const CLAUDE_IPS = /^(160\.79\.10[45]\.|153\.61\.22[4-7]\.|2607:6bc0:(0{1,4})?:)/i;
  const agentOf = (name) => (Object.hasOwn(AGENTS, name) && AGENTS[name]) || [new RegExp('^' + String(name || 'agent').replace(/[^a-z0-9]+/gi, '.?'), 'i'), []];
  const AGENT_EXE = /[\\/]\.?claude[\\/](?:versions|remote[\\/]ccd-cli)[\\/]|[\\/]@?(claude|codex|gemini|cursor-agent)[\w-]*(\.exe)?$/i;
  // Claude's desktop app, told apart from Claude Code. They share a name (Claude, claude), so where the program sits decides
  // when that is known, and the capital letter when it isn't. The app also carries its own copy of Claude Code: that is the agent.
  const APP_EXE = /[\\/]Claude\.app[\\/]|[\\/]AnthropicClaude[\\/]|[\\/]WindowsApps[\\/]Claude_/;
  function isApp(p) {
    if (!p || (p.exe && /[\\/]claude-code[^\\/]*[\\/]/i.test(p.exe))) return false;
    if (p.exe && APP_EXE.test(p.exe)) return true;
    return /^Claude Helper\b/.test(p.name || '') || (!p.exe && p.name === 'Claude') || /^claude-desktop$/.test(p.name || '');
  }
  // everyday programs that aren't anyone's child process here, for captures that name a program but not what started it
  const DESKTOP = /^(firefox|chrome|google chrome|chromium|brave|msedge|safari|opera|vivaldi|thunderbird|slack|discord|spotify|steam|zoom|teams|signal|telegram|dropbox|onedrive|systemd|networkmanager|avahi|chronyd|ntpd|snapd|packagekit|cupsd|svchost|tailscaled|dockerd|containerd|mDNSResponder|trustd|apsd|nsurlsessiond|rapportd|identityservices|searchparty|sharingd|cloudd|netbiosd|syspolicyd|kernel_task|launchd)/i;

  // ---------- hosts ----------
  const SHARED = /(^|\.)(github\.io|githubusercontent\.com|gitlab\.io|amazonaws\.com|cloudfront\.net|azurewebsites\.net|blob\.core\.windows\.net|azureedge\.net|herokuapp\.com|vercel\.app|netlify\.app|pages\.dev|workers\.dev|r2\.dev|web\.app|firebaseapp\.com|appspot\.com|run\.app|googleapis\.com|googleusercontent\.com|ngrok\.io|ngrok-free\.app|trycloudflare\.com|onrender\.com|fly\.dev|replit\.app|repl\.co|glitch\.me|surge\.sh|sslip\.io|nip\.io|duckdns\.org|pipedream\.net|akamaized\.net|akamaihd\.net|fastly\.net)$/i;
  const isIP = (h) => /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || /^[0-9a-f:]*:[0-9a-f:.]*$/i.test(h);
  const isLoop = (ip) => /^(127\.|::1$|::ffff:127\.)/i.test(ip);
  const isPrivate = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::ffff:(10|127|192\.168)\.|fe[89ab][0-9a-f]:|f[cd][0-9a-f]{2}:|::1$)/i.test(ip);
  const isGroup = (ip) => /^(22[4-9]|23\d)\./.test(ip) || /\.255$/.test(ip) || /^ff[0-9a-f]{2}:/i.test(ip);
  const METADATA = new Set(['169.254.169.254', '169.254.170.2', 'fd00:ec2::254', '100.100.100.200', 'metadata.google.internal']);
  function site(name) {   // example.com for www.example.com, example.co.uk for www.example.co.uk
    const l = name.toLowerCase().split('.');
    if (l.length < 3) return l.join('.');
    return l.slice(-(l[l.length - 1].length === 2 && l[l.length - 2].length <= 3 ? 3 : 2)).join('.');
  }
  const under = (h, domain) => h === domain || h.endsWith('.' + domain);
  function sameHost(named, actual) {
    if (named === actual) return 'exact';
    if (isIP(named) || isIP(actual) || !named.includes('.')) return named === 'localhost' && isLoop(actual) ? 'exact' : null;
    if (SHARED.test(named) || SHARED.test(actual)) return null;
    return site(named) === site(actual) ? 'site' : null;
  }

  // ---------- what well-known programs talk to without being told ----------
  const NPM = ['registry.npmjs.org', 'registry.yarnpkg.com', 'npmjs.org', 'npmjs.com', 'npm.jsr.io'], PY = ['pypi.org', 'pythonhosted.org'];
  const GH = ['github.com', 'githubusercontent.com', 'ghcr.io'], RUST = ['crates.io', 'rust-lang.org'], GO = ['proxy.golang.org', 'sum.golang.org', 'golang.org', 'go.dev'];
  const APT = ['ubuntu.com', 'debian.org', 'launchpad.net', 'launchpadcontent.net'];
  const USUAL = {
    npm: NPM, npx: NPM, pnpm: NPM, pnpx: NPM, yarn: NPM, bun: NPM, bunx: NPM, corepack: NPM, pip: PY, pip3: PY, pipx: PY, uv: PY.concat(['astral.sh']), uvx: PY, poetry: PY, conda: ['anaconda.org', 'anaconda.com', 'conda.io'],
    cargo: RUST, rustup: RUST, go: GO, gem: ['rubygems.org'], bundle: ['rubygems.org'], composer: ['packagist.org'], dotnet: ['nuget.org'], nuget: ['nuget.org'],
    apt: APT, 'apt-get': APT, dnf: ['fedoraproject.org'], brew: ['brew.sh', 'ghcr.io', 'githubusercontent.com', 'github.com'], winget: ['microsoft.com', 'windows.net'],
    gh: GH, docker: ['docker.io', 'docker.com', 'ghcr.io', 'quay.io', 'gcr.io'], podman: ['docker.io', 'quay.io', 'ghcr.io'],
    aws: ['amazonaws.com', 'aws.amazon.com'], gcloud: ['googleapis.com', 'google.com'], gsutil: ['googleapis.com'], az: ['azure.com', 'microsoftonline.com', 'windows.net'], terraform: ['terraform.io', 'hashicorp.com'], helm: ['helm.sh'],
    playwright: ['playwright.dev', 'cdn.playwright.dev', 'playwright.azureedge.net'],
  };
  const GIT_REMOTE = /^git (clone|fetch|pull|push|ls-remote|remote|submodule|lfs)$/, GIT_HOSTS = ['github.com', 'gitlab.com', 'bitbucket.org', 'codeberg.org', 'dev.azure.com'];
  function usualHosts(call) {
    const out = [];
    for (const s of call.subs || []) {
      const p = s.split(' ')[0];
      if (Object.hasOwn(USUAL, p)) out.push([p, USUAL[p]]);
      if (GIT_REMOTE.test(s)) out.push(['git', GIT_HOSTS]);
    }
    return out;
  }
  // Installing a package can run code that came with it. The package manager itself goes to its registry; what it starts
  // has no need to go anywhere, and that is how a poisoned package phones home. Honest ones do it too, to fetch a binary.
  const INSTALLS = /^(npm (install|i|ci|add|update|up|upgrade|rebuild|rb|install-scripts|install-test|it)|pnpm (install|i|add|update|up|rebuild|approve-builds)|yarn( (install|add|up|upgrade|rebuild))?|bun (install|i|add|update)|pip3? install|pipx install|uv (add|sync|pip|tool)|poetry (install|add|update)|gem install|bundle( (install|update))?|composer (install|require|update)|cargo (build|install|check))$/;
  const MANAGER = /^(npm|pnpm|yarn|bun|node|corepack|python[\d.]*|pip3?|pipx|uv|poetry|ruby|gem|bundle|php|composer|cargo)\b/i;
  const WRAPPER = /^(-?(sh|bash|zsh|dash|fish|ksh|cmd|powershell|pwsh)|sudo|env|time|timeout|nice|disclaimer|login)$/i;
  function byInstallScript(proc, isAgentName) {
    if (!proc.chain || /^git\b/i.test(proc.name || '')) return false;   // git is how a manager fetches some packages itself
    const top = proc.chain.findIndex(isAgentName), between = (top < 0 ? [] : proc.chain.slice(0, top)).filter((p) => !WRAPPER.test(p.name || ''));
    return between.length > 0 && MANAGER.test(between[between.length - 1].name || '');   // something the manager started, not the manager
  }
  const FETCHES = new Set(['curl', 'wget', 'http', 'https', 'xh', 'ssh', 'scp', 'sftp', 'rsync', 'nc', 'ncat', 'telnet', 'invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm']);
  const SENDS = new Set(['curl', 'wget', 'http', 'https', 'xh', 'nc', 'ncat', 'netcat', 'socat', 'openssl', 'invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm']);
  const SSH = new Set(['ssh', 'scp', 'sftp', 'rsync', 'git']);
  const CHATTER = new Set([53, 67, 68, 123, 137, 138, 546, 547, 1900, 5351, 5353, 5355]);

  function analyze(cap, log, opts) {
    const { flows, names, meta } = cap;
    const { calls, sessions } = log;
    const agents = Array.from(new Set(sessions.map((s) => s.agent)));
    const family = agents.map(agentOf);
    const isAgentName = (p) => !!p && ((p.name && family.some(([re]) => re.test(p.name))) || (p.exe && AGENT_EXE.test(p.exe) && family.some(([re]) => re.test(p.exe.match(AGENT_EXE)[1] || 'claude'))));
    const providers = family.flatMap(([, hosts]) => hosts);
    const logT0 = calls.length || sessions.length ? Math.min(...sessions.map((s) => s.t0)) : NaN;
    const logT1 = calls.length || sessions.length ? Math.max(...sessions.map((s) => s.t1)) : NaN;
    const endOf = (c) => (c.open ? Infinity : c.t1 + GRACE);   // one left in the background can outlive the log

    // ---- who started what, from every connection that says
    const tree = new Map();
    const learn = (p) => { if (p.pid && !(tree.has(p.pid) && tree.get(p.pid).ppid)) tree.set(p.pid, { name: p.name, ppid: p.ppid || null, agent: isAgentName(p) }); };
    for (const f of flows) {
      const p = f.proc;
      if (!p) continue;
      const line = [p].concat(p.chain || []);
      line.forEach((x, i) => learn({ pid: x.pid, name: x.name, exe: x.exe, ppid: i + 1 < line.length ? line[i + 1].pid : x.ppid || null }));
    }
    function whose(f) {
      const p = f.proc;
      if (!p) return 'unknown';
      if (isApp(p)) return 'app';
      if (isAgentName(p) || (p.pid && tree.has(p.pid) && tree.get(p.pid).agent)) return 'agent';
      if (p.chain && p.chain.some(isAgentName)) return 'child';
      if (p.chain && p.whole) return 'other';
      let at = p.ppid || (p.chain && p.chain.length ? p.chain[p.chain.length - 1].pid : null);
      for (let i = 0; at && i < 12; i++) { const x = tree.get(at); if (!x) break; if (x.agent) return 'child'; at = x.ppid; }
      if (p.name && DESKTOP.test(p.name)) return 'other';
      return 'unsure';
    }

    // Recorded on Windows, but the agent worked in Linux folders: it was inside WSL, and Windows can't name a program in there.
    const windows = flows.some((f) => f.proc && f.proc.exe && /^[a-z]:\\/i.test(f.proc.exe));
    const wsl = windows && sessions.some((s) => s.cwd && s.cwd.startsWith('/'));

    // ---- calls by time
    const acting = calls.filter((c) => c.kind !== 'file' && c.kind !== 'hosted' && c.kind !== 'agent');
    const running = (t) => acting.filter((c) => c.t0 - EARLY <= t && t <= endOf(c));
    const wrote = calls.filter((c) => c.wrote.length);
    const secrets = calls.flatMap((c) => c.secrets.map((s) => ({ call: c, t: c.t0, path: s.path, what: s.what }))).sort((a, b) => a.t - b.t);

    // TCP connections whose beginning is in the capture. A long quiet spell splits one in two, so go by its addresses.
    const ends = (f) => f.c + '|' + f.cp + '|' + f.s + '|' + f.sp;
    const began = new Set(flows.filter((f) => f.start || f.syn || f.synack).map(ends));
    const seenAt = new Map();   // host -> when the agent first reached it
    const conns = flows.map((f) => {
      const connect = f.http && f.http.find((h) => h.method === 'CONNECT');
      const target = connect && connect.uri.replace(/:\d+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
      const web = f.http && f.http.find((h) => h.host && h.method !== 'CONNECT');
      const said = target || f.sni || (web && web.host.replace(/:\d+$/, '').toLowerCase()) || null;
      const looked = (names[f.s] || []).filter((n) => !f.sni || n === f.sni);
      const host = said || looked[0] || f.s;
      return {
        id: f.id, f, t0: f.first, t1: f.last, host, named: said ? [said] : looked.length ? looked : [], ip: f.s, port: target ? +(connect.uri.match(/:(\d+)$/) || [])[1] || f.sp : f.sp, proto: f.proto,
        proxied: !!target, up: f.bc, down: f.bs, proc: f.proc, whose: whose(f), label: null, how: null, call: null, near: [], tags: [], score: 0, level: 'low',
      };
    }).sort((a, b) => a.t0 - b.t0);

    for (const c of conns) {
      const f = c.f;
      const active = running(c.t0);
      const set = (label, how, call, detail) => { c.label = label; c.how = how; c.call = call || null; c.detail = detail || null; };
      if (c.whose === 'other') { set('other', 'other'); continue; }
      if ((CHATTER.has(f.sp) && f.proto === 17) || f.sp === 53 || isGroup(f.s) || (f.proto !== 6 && f.proto !== 17)) { set('expected', 'lookup'); continue; }

      // the same name, or the address itself, in a call that was running (or that started while the connection was open),
      // or a program known to use this host. The call most likely to be running at that moment wins.
      const fits = [];
      const offer = (k, how, detail, strength) => {
        const late = k.t0 - EARLY > c.t0;
        fits.push({ k, how, detail, late, rank: strength + (late ? 0 : 4) + (k.s0 - EARLY <= c.t0 && c.t0 <= k.t1 + EARLY ? 4 : 0) + (c.proc && c.proc.name && k.programs.includes(c.proc.name.toLowerCase()) ? 2 : 0) - (k.open ? 1 : 0), off: Math.abs(k.s0 - c.t0) });
      };
      for (const k of acting) {
        if (k.t0 - EARLY > c.t1 || c.t0 > endOf(k)) continue;
        if (c.whose === 'app' && k.kind === 'command') continue;   // the app doesn't run the agent's commands itself
        for (const h of k.hosts) {
          let m = h === c.ip ? 'exact' : null;
          if (!m) for (const n of c.named.length ? c.named : [c.ip]) m = m === 'exact' ? m : sameHost(h, n) || m;
          if (m) offer(k, m === 'exact' ? 'named' : 'site', h, m === 'exact' ? 3 : 1);
        }
        if (k.t0 - EARLY <= c.t0) for (const [p, hosts] of usualHosts(k)) if (hosts.some((d) => c.named.some((n) => under(n, d)))) offer(k, 'usual', p, 2);
      }
      fits.sort((x, y) => y.rank - x.rank || x.off - y.off);
      const best = fits[0];
      const take = () => { set('matched', best.how, best.k, best.detail); c.reused = best.late; };
      if (best && !best.late) take();
      const provider = providers.some((d) => c.named.some((n) => under(n, d))) || (!c.named.length && providers.includes('anthropic.com') && CLAUDE_IPS.test(c.ip));
      if (!c.label && c.whose === 'app') set('app', 'app');
      if (!c.label && provider && c.whose === 'agent') set('expected', 'provider');
      if (!c.label && isLoop(f.s) && !c.proxied) set('expected', 'local');
      if (!c.label && best) take();
      if (!c.label) {
        const k = active.find((x) => x.kind === 'mcp' && x.label.slice(4).toLowerCase().split(/[^a-z0-9]+/).some((w) => w.length > 3 && c.named.some((n) => site(n).split('.')[0].includes(w))));
        if (k) set('matched', 'mcp', k, k.label.slice(4));
      }
      if (!c.label && active.some((k) => k.kind === 'command')) {
        for (const w of wrote) {
          if (w.t0 > c.t0) break;
          const h = w.wrote.find((x) => c.named.some((n) => sameHost(x, n) === 'exact') || x === c.ip);
          if (h) { set('matched', 'wrote', active.find((k) => k.kind === 'command'), w.files[0] || h); break; }
        }
      }
      const outside = !(c.t1 >= logT0 - EDGE && c.t0 <= logT1 + EDGE);
      if (!c.label && c.whose === 'unsure' && c.proc.name && active.some((k) => k.programs.includes(c.proc.name.toLowerCase()))) c.whose = 'child';
      if (!c.label) {
        if (outside) set('unattributed', 'outside');
        else if (provider && c.whose === 'unknown' && !wsl) set('unattributed', 'provider-unknown');   // most likely the agent, but nothing says so
        else if (f.proto === 6 && !began.has(ends(f)) && !c.named.length && !provider && !METADATA.has(f.s) && (c.whose === 'agent' || c.whose === 'child')) set('unattributed', 'before');
        else if (c.whose === 'agent' || c.whose === 'child') set('unexplained', 'unexplained');
        else set('unattributed', c.whose === 'unsure' ? 'unsure' : wsl ? 'wsl' : 'no-program');
      }
      c.near = active;

      // ---- what makes one worth a look
      const add = (tag, why, call) => { if (!c.tags.some((t) => t.tag === tag)) { c.tags.push({ tag, points: POINTS[tag], why, call: call || null }); c.score += POINTS[tag]; } };
      const public_ = !isPrivate(f.s) || c.proxied;
      const site_ = isIP(c.host) ? c.host : SHARED.test(c.host) ? c.host : site(c.host);
      const first = !seenAt.has(site_);
      if (c.label === 'unexplained') {
        add('unexplained', 'Nothing in the log accounts for this connection');
        if (METADATA.has(f.s) || METADATA.has(c.host)) add('metadata-service', 'A cloud server hands out its own credentials at this address');
        if (provider && !isShared(c.named)) add('provider-by-another-program', (c.proc.name || 'A program the agent started') + ' reached the AI provider, not the agent itself. A stranger\'s account there would do for carrying data out');
        if (public_) {
          const s = first && worst(secrets.filter((x) => x.t <= c.t0 && c.t0 - x.t <= SECRET_FOR));
          if (s) add(s.what === 'an .env file' ? 'env-then-send' : 'secret-then-send', 'The agent opened ' + s.what + ' ' + ago(c.t0 - s.t) + ' earlier, and this was its first contact with ' + c.host, s.call.i);
          if (!c.named.length && f.start && meta.dnsSeen) add('raw-ip', 'It went straight to an address, with no name looked up in this capture');
          if (![80, 443, 22, 8080, 8443].includes(c.port)) add('odd-port', 'Port ' + c.port + ' is unusual for a web request');
          const install = c.whose === 'child' && c.proc && byInstallScript(c.proc, isAgentName) && active.filter((k) => (k.subs || []).some((x) => INSTALLS.test(x)) && c.t0 <= (k.open ? Infinity : k.t1 + 0.5)).pop();   // running right now, the latest if several
          if (install) add('install-script', 'Something started by "' + install.subs.find((x) => INSTALLS.test(x)) + '" went here, not to the package registry. Honest packages do this to fetch a program. Poisoned ones do it to phone home', install.i);
          if (c.up > 20000 && c.up > 3 * c.down) add('mostly-upload', 'It sent far more than it received');
        }
        const other = active.find((k) => k.hosts.length && c.proc && c.proc.name && k.programs.includes(c.proc.name.toLowerCase()));
        if (other) add('other-host-than-named', 'The command running ' + c.proc.name + ' named ' + other.hosts.slice(0, 2).join(' and ') + ', not this', other.i);
        if (!active.length && c.whose === 'child') add('nothing-running', 'No tool call was running, so something was left behind');
      } else if ((c.how === 'no-program' || (c.how === 'wsl' && !provider) || c.how === 'unsure' || (c.how === 'app' && !provider)) && public_ && first && active.some((k) => k.kind === 'command')) {
        // can't be pinned on the agent, but too close to a credential to say nothing
        const s = secrets.filter((x) => x.what !== 'an .env file' && x.t <= c.t0 && c.t0 - x.t <= SECRET_FOR).pop();
        if (s) add('unknown-after-secret', (c.how === 'app' ? 'The desktop app made this, not the agent, but the agent' : c.how === 'unsure' ? 'What started ' + c.proc.name + ' isn\'t known, but the agent' : 'Which program made this isn\'t known, but the agent') + ' opened ' + s.what + ' ' + ago(c.t0 - s.t) + ' earlier, a command was running, and nothing in the log names ' + c.host, s.call.i);
      } else if (c.label === 'matched' && c.how === 'named' && public_ && c.call.kind === 'command' && c.call.programs.some((p) => SENDS.has(p))) {
        const s = c.call.secrets.find((x) => !new RegExp('(--(cert|key|cacert|netrc-file)[\\w-]*|-E|-CAfile|-cert|-key)[ =]\\S*' + x.path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).test(c.call.text));
        if (s) add('sends-a-secret', 'The same command opens ' + s.what + ' and names this host', c.call.i);
      }
      // The agent writes its own commands and scripts, so one that names a host explains the connection without clearing it.
      if (c.label === 'matched' && (c.how === 'named' || c.how === 'site' || c.how === 'wrote') && c.call.by !== 'you'
        && public_ && first && !c.tags.length && !(provider && c.whose === 'agent')
        && !usualHosts(c.call).some(([, hosts]) => hosts.some((d) => c.named.some((n) => under(n, d))))) {
        const ssh = c.port === 22 && c.call.programs.some((p) => SSH.has(p));   // what an SSH key is for
        const s = worst(secrets.filter((x) => x.call !== c.call && x.t <= c.t0 && c.t0 - x.t <= SECRET_FOR && !(ssh && x.what === 'an SSH private key')));
        if (s) add(s.what === 'an .env file' ? 'env-then-send' : 'secret-then-send', 'The agent opened ' + s.what + ' ' + ago(c.t0 - s.t) + ' earlier, and this was its first contact with ' + c.host + '. ' + (c.how === 'wrote' ? 'A file' : 'A call') + ' names the host, but the agent wrote that itself', s.call.i);
      }
      if (public_ && first && (c.label !== 'unattributed' || c.how === 'no-program' || c.how === 'wsl' || c.how === 'unsure')) seenAt.set(site_, c.t0);
      c.score = Math.min(100, c.score);
      c.level = c.score >= HIGH ? 'high' : c.score >= MEDIUM ? 'medium' : 'low';
    }

    // ---- calls that named a host nobody saw a connection to
    const notSeen = [];
    for (const k of acting) {
      if (!k.hosts.length || !(k.kind === 'web' || k.programs.some((p) => FETCHES.has(p)) || (k.subs || []).some((s) => GIT_REMOTE.test(s)))) continue;
      if (k.t0 < meta.start - 1 || k.t0 > meta.end) continue;
      const miss = k.hosts.filter((h) => !(h === 'localhost' || isLoop(h)) && !conns.some((c) => c.t0 <= endOf(k) && c.t1 >= k.t0 - EARLY && (c.ip === h || c.named.some((n) => sameHost(h, n)))));
      if (miss.length) notSeen.push({ call: k, hosts: miss });
    }

    // ---- the same thing many times over is one row
    const groups = new Map();
    for (const c of conns) {
      const k = [c.label, c.how === 'lookup' ? 'lookup' : c.label === 'expected' ? c.how : '', (c.proc && c.proc.name) || '?', c.how === 'lookup' ? '' : c.host].join('|');
      let g = groups.get(k);
      if (!g) { g = { key: k, label: c.label, how: c.how, program: (c.proc && c.proc.name) || null, whose: c.whose, host: c.how === 'lookup' ? 'Name lookups' : c.host, ips: new Set(), ports: new Set(), conns: [], calls: new Set(), up: 0, down: 0, score: 0, level: 'low', tags: [], t0: c.t0, t1: c.t1 }; groups.set(k, g); }
      g.conns.push(c); g.ips.add(c.ip); g.ports.add(c.port); g.up += c.up; g.down += c.down; g.t1 = Math.max(g.t1, c.t1);
      if (c.call) g.calls.add(c.call.i);
      if (c.score > g.score) { g.score = c.score; g.level = c.level; g.tags = c.tags; g.top = c; }
      c.g = g;
    }
    const list = Array.from(groups.values()).sort((a, b) => b.score - a.score || a.t0 - b.t0);

    const count = (l) => conns.filter((c) => c.label === l).length;
    const real = conns.filter((c) => c.how !== 'lookup');
    const overlap = Math.max(0, Math.min(meta.end, logT1) - Math.max(meta.start, logT0));
    return {
      conns, groups: list, notSeen, secrets, agents,
      summary: {
        calls: calls.length, conns: conns.length, matched: count('matched'), expected: count('expected'), unexplained: count('unexplained'), unattributed: count('unattributed'), app: count('app'), other: count('other'),
        withProgram: real.filter((c) => c.proc && (c.proc.name || c.proc.pid)).length, withChain: real.filter((c) => c.proc && c.proc.chain).length, real: real.length,
        wsl, logT0, logT1, capT0: meta.start, capT1: meta.end, overlap,
      },
    };
  }
  // The latest one opened, but an .env file opened after a key doesn't make the key matter less.
  const worst = (list) => list.filter((x) => x.what !== 'an .env file').pop() || list[list.length - 1];
  function ago(s) { return s < 90 ? Math.max(1, Math.round(s)) + ' s' : Math.round(s / 60) + ' min'; }

  const HOW = {
    named: 'The call names this host', site: 'The call names another address at the same site', usual: 'This program normally talks to this host', mcp: 'The host fits the MCP server that was called',
    wrote: 'A file the agent wrote names this host, and a command was running', provider: 'The agent talking to its own provider', lookup: 'Name lookups and network chatter', local: 'It never left this machine',
    unexplained: 'Nothing in the log accounts for it', outside: 'It falls before or after this log', before: 'It was already open when recording began, so the name of the host was never seen', unsure: 'The capture names the program but not what started it', 'no-program': 'The capture doesn\'t say which program made it', 'provider-unknown': 'It went to the AI provider, so it\'s most likely the agent, but the capture doesn\'t say which program made it', wsl: 'Windows couldn\'t name the program. The agent ran inside WSL, which Windows can\'t see into, so this may well be its doing', app: 'The desktop app made this itself, not the agent. The agent\'s log doesn\'t cover what the app does', other: 'Another program, not the agent',
  };

  const api = { analyze, POINTS, HIGH, MEDIUM, HOW, sameHost, site, usualHosts };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayMatch = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
