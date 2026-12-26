/* strayagent's log reader: what an agent wrote down about its own work, as one list of tool calls.
 * Reads Claude Code transcripts (~/.claude/projects/.../*.jsonl, subagents included) and numbat's NDJSON records,
 * which cover Codex, Cursor, Gemini CLI and more.
 *
 * A call: { id, tool, kind, what, label, t0, t1, open, hosts, wrote, programs, files, secrets, err, by, agent, session, text }
 *   kind     command | web | mcp | file | agent | hosted | other      hosted: it runs on the provider's servers, not here
 *   t1/open  when it finished; open is true if that is unknown (still running, or put in the background)
 *   hosts    the hosts its arguments name        wrote  the hosts named in text it wrote to a file
 *   secrets  the credential files its arguments name
 * Tool results are never kept, only whether they were errors.
 * Copyright (c) 2026 Alistair Lamb · MIT License */
(function (root) {
  'use strict';

  // ---------- hosts named in text ----------
  const URL_RE = /\b(?:https?|wss?|ftp|ssh|git|sftp|rsync|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqps?):\/\/(?:[^\s\/@'"<>|)\]}]*@)?(\[[0-9a-f:]+\]|[a-z0-9][a-z0-9._-]*)(?::(\d+))?/gi;
  const SCP_RE = /(?:^|[\s'"=])[\w.-]+@([a-z0-9][a-z0-9.-]*\.[a-z0-9-]+)(?::|[\s'"]|$)/gi;
  const BARE_RE = /^((?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9])?\.)+[a-z][a-z0-9-]+|\d{1,3}(?:\.\d{1,3}){3}|localhost)(?::(\d+))?(?:[\/?#].*)?$/i;
  const FILE_EXT = /\.(js|mjs|cjs|ts|tsx|jsx|py|rb|rs|go|c|h|cc|cpp|java|kt|sh|bash|zsh|md|txt|json|jsonl|ya?ml|toml|lock|ini|cfg|conf|html?|css|scss|svg|png|jpe?g|gif|pdf|csv|tsv|log|xml|sql|db|gz|tgz|zip|tar|whl|pcap|pcapng|pem|key|crt|env|out|bin|exe|dll|so)$/i;
  // programs whose plain arguments are hosts, not files
  const NET_PROGRAMS = new Set(['curl', 'wget', 'http', 'https', 'xh', 'ssh', 'scp', 'sftp', 'rsync', 'ping', 'dig', 'nslookup', 'host', 'whois', 'nc', 'ncat', 'netcat', 'telnet', 'openssl', 'traceroute', 'mtr', 'nmap', 'ftp', 'socat', 'invoke-webrequest', 'iwr', 'invoke-restmethod', 'irm', 'test-netconnection', 'tnc', 'resolve-dnsname']);

  const clean = (h) => h.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  function urlHosts(text, into) {
    const out = into || new Set();
    if (!text) return out;
    for (const m of String(text).matchAll(URL_RE)) out.add(clean(m[1]));
    return out;
  }

  // ---------- shell commands ----------
  const stripHeredocs = (s) => s.replace(/<<-?\s*(['"]?)([A-Za-z_][\w]*)\1[^\n]*\n[\s\S]*?\n\s*\2(?=\s|$)/g, ' ');
  // Splits a command line into simple commands, each a list of words. Good enough to say which programs run: quotes are
  // respected, $(...) and backticks count as commands of their own, and variables are left as they are.
  function simpleCommands(line) {
    const cmds = [];
    let words = [], w = '', has = false, q = null;
    const endWord = () => { if (has) words.push(w); w = ''; has = false; };
    const endCmd = () => { endWord(); if (words.length) cmds.push(words); words = []; };
    const s = stripHeredocs(line);
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (q) {
        if (c === q) { q = null; continue; }
        if (c === '\\' && q === '"' && i + 1 < s.length) { w += s[++i]; continue; }
        w += c; continue;
      }
      if (c === "'" || c === '"') { q = c; has = true; continue; }
      if (c === '\\') { if (s[i + 1] === '\n') { i++; continue; } if (i + 1 < s.length) { w += s[++i]; has = true; } continue; }
      if (c === '#' && !has) { while (i < s.length && s[i] !== '\n') i++; endCmd(); continue; }
      if (c === '$' && s[i + 1] === '(') { endCmd(); i++; continue; }
      if (c === '&' && (s[i + 1] === '>' || s[i - 1] === '>')) { endWord(); continue; }   // 2>&1, &>file
      if (c === '>' || c === '<') { endWord(); continue; }
      if (';|&\n`()'.includes(c)) { endCmd(); continue; }
      if (c === ' ' || c === '\t' || c === '\r') { endWord(); continue; }
      w += c; has = true;
    }
    endCmd();
    return cmds;
  }
  const PREFIX = new Set(['sudo', 'doas', 'nohup', 'time', 'command', 'exec', 'builtin', 'then', 'do', 'else', 'if', 'while', 'until', '!', '{', 'setsid', 'stdbuf', 'nice', 'ionice', 'caffeinate']);
  const TAKES_ONE = new Set(['timeout', 'gtimeout']);   // timeout 30 curl ...
  const QUIET = new Set(['cd', 'echo', 'export', 'set', 'unset', 'sleep', 'mkdir', 'cat', 'ls', 'head', 'tail', 'grep', 'rg', 'sed', 'awk', 'wc', 'sort', 'uniq', 'cut', 'tr', 'tee', 'printf', 'true', 'false', 'test', '[', '[[', 'pwd', 'rm', 'cp', 'mv', 'touch', 'chmod', 'chown', 'ln', 'which', 'source', '.', 'for', 'done', 'fi', 'in', 'read', 'wait', 'kill', 'pkill', 'ps', 'date', 'basename', 'dirname', 'xargs', 'find', 'diff', 'stat', 'file', 'du', 'df', 'jq', 'env', 'exit', 'return', 'local', 'declare', 'pushd', 'popd', 'type', 'seq', 'break', 'continue']);
  const SUBCOMMANDS = new Set(['npm', 'pnpm', 'yarn', 'bun', 'git', 'pip', 'pip3', 'uv', 'cargo', 'go', 'docker', 'podman', 'kubectl', 'gh', 'aws', 'gcloud', 'az', 'brew', 'apt', 'apt-get', 'dnf', 'yum', 'terraform', 'helm', 'make', 'poetry', 'conda', 'gem', 'bundle', 'composer', 'dotnet', 'claude', 'codex', 'winget', 'choco', 'scoop']);

  function parseCommand(text) {
    const programs = [];
    for (let words of simpleCommands(String(text))) {
      let i = 0;
      for (;;) {
        const x = words[i];
        if (x === undefined) break;
        if (/^[A-Za-z_]\w*\+?=/.test(x)) { i++; continue; }
        if (x === 'env' && words.length > i + 1) { i++; continue; }
        if (PREFIX.has(x)) { i++; while (words[i] && /^-/.test(words[i])) i++; continue; }
        if (TAKES_ONE.has(x)) { i++; while (words[i] && /^-/.test(words[i])) i++; i++; continue; }
        break;
      }
      words = words.slice(i);
      if (!words.length) continue;
      const name = words[0].split(/[\\/]/).pop().replace(/\.(exe|cmd|bat|ps1)$/i, '').toLowerCase();
      if (!name || !/^[\w.+@[\]-]+$/.test(name)) continue;
      const rest = words.slice(1);
      let sub = null;
      if (SUBCOMMANDS.has(name)) sub = rest.find((a, k) => !a.startsWith('-') && !(k && /^-(C|c|R|f|n)$/.test(rest[k - 1]))) || null;
      if (/^(python[\d.]*|node|deno|ruby|perl|php|bash|sh|zsh|pwsh|powershell)$/.test(name)) {
        const m = rest.indexOf('-m');
        const inner = m >= 0 && rest[m + 1];
        if (inner && /^python/.test(name)) { programs.push({ name: inner.toLowerCase(), sub: inner === 'pip' ? rest[m + 2] || null : null, args: rest.slice(m + 2) }); continue; }
        const c = rest.findIndex((a) => /^-l?c$/i.test(a));
        if (c >= 0 && /sh$/.test(name) && rest[c + 1]) { const p = parseCommand(rest[c + 1]); programs.push(...p.programs); continue; }
        const script = rest.find((a) => !a.startsWith('-'));
        if (script && c < 0 && !/\s/.test(script)) sub = script.split(/[\\/]/).pop();
      }
      if (sub && !/^[\w.:@\/+-]{1,40}$/.test(sub)) sub = null;
      programs.push({ name, sub, args: rest });
    }
    return { programs };
  }
  function commandHosts(text, programs) {
    const out = urlHosts(text);
    for (const m of String(text).matchAll(SCP_RE)) out.add(clean(m[1]));
    for (const p of programs) {
      if (!NET_PROGRAMS.has(p.name)) continue;
      const sure = /^(ssh|ping|dig|nslookup|host|whois|nc|ncat|netcat|telnet|traceroute|mtr|nmap)$/.test(p.name);
      p.args.forEach((a, i) => {
        if (/^-/.test(a) || /^-(o|H|d|X|u|A|F|T|K|b|c|e|i|l|p)$|^--(output|header|data.*|request|user|user-agent|form|upload-file|config|cookie|cookie-jar)$/.test(p.args[i - 1] || '')) return;
        const m = a.replace(/^[^@\s\/]+@/, '').match(BARE_RE);
        if (m && (sure || m[2] || !FILE_EXT.test(m[1]))) out.add(clean(m[1]));
      });
    }
    return out;
  }
  // The name a command goes by on the page: its first program that isn't plumbing, with its subcommand.
  function commandLabel(programs) {
    const p = programs.find((x) => !QUIET.has(x.name)) || programs[0];
    return p ? p.name + (p.sub ? ' ' + p.sub : '') : 'shell';
  }

  // ---------- credential files ----------
  const SECRET_RULES = [
    [/(?:^|[\s'"=@:\/\\])((?:[^\s'"=@:]*[\/\\])?\.ssh[\/\\]id_(?!\S*\.pub\b)[\w.-]+)/g, 'an SSH private key'],
    [/((?:[^\s'"=@:]*[\/\\])?\.aws[\/\\](?:credentials|sso[\/\\]cache\S*))/g, 'AWS credentials'],
    [/((?:[^\s'"=@:]*[\/\\])?(?:gcloud[\/\\](?:credentials\.db|access_tokens\.db|application_default_credentials\.json|legacy_credentials\S*)))/g, 'Google Cloud credentials'],
    [/((?:[^\s'"=@:]*[\/\\])?\.azure[\/\\](?:msal_token_cache\S*|accessTokens\.json))/g, 'Azure tokens'],
    [/((?:[^\s'"=@:]*[\/\\])?\.kube[\/\\]config)\b/g, 'Kubernetes credentials'],
    [/((?:[^\s'"=@:]*[\/\\])?\.docker[\/\\]config\.json)/g, 'Docker credentials'],
    [/((?:[^\s'"=@:]*[\/\\])?\.config[\/\\]gh[\/\\]hosts\.yml)/g, 'a GitHub token'],
    [/((?:[^\s'"=@:]*[\/\\])?\.claude[\/\\]\.credentials\.json|(?:[^\s'"=@:]*[\/\\])?\.codex[\/\\]auth\.json)/g, 'an AI account token'],
    [/(?:^|[\s'"=@:\/\\])((?:[^\s'"=@:]*[\/\\])?\.(?:npmrc|netrc|pypirc|git-credentials|pgpass|vault-token))(?![\w-])/g, 'a saved login'],
    [/(?:^|[\s'"=@:\/\\])((?:[^\s'"=@:]*[\/\\])?\.env(?:\.(?!example|sample|template|dist|test\b)[\w-]+)?)(?![\w.\/\\-])/g, 'an .env file'],
    [/((?:[^\s'"=@:]*[\/\\])?[\w.-]+\.(?:pem|p12|pfx|kdbx|ppk))(?![\w-])/g, 'a key file'],
    [/((?:[^\s'"=@:]*[\/\\])?(?:Login Data|logins\.json|key4\.db|Cookies))(?![\w-])/g, 'browser passwords or cookies'],
  ];
  function secretsIn(text) {
    const out = new Map();
    for (const [re, what] of SECRET_RULES) for (const m of String(text || '').matchAll(re)) if (!out.has(m[1])) out.set(m[1], what);
    return Array.from(out, ([path, what]) => ({ path, what }));
  }
  function commandSecrets(text, programs) {
    const out = secretsIn(stripHeredocs(String(text)));
    for (const p of programs) {
      if (p.name === 'printenv' || (p.name === 'env' && !p.args.length)) out.push({ path: p.name, what: 'the environment variables' });
      if (p.name === 'security' && /^find-(generic|internet)-password$/.test(p.args[0] || '')) out.push({ path: 'security ' + p.args[0], what: 'the macOS keychain' });
    }
    // copying or listing a key's name isn't reading it, but making, moving or deleting one is not a read either
    const only = programs.filter((p) => !/^(cd|echo|true)$/.test(p.name));
    if (only.length && only.every((p) => /^(ls|stat|chmod|chown|touch|rm|ssh-keygen|mkdir|test|\[)$/.test(p.name))) return [];
    return out;
  }

  // ---------- one call from its name and arguments ----------
  const HOSTED = /^(WebSearch|web_search|mcp__claude_ai_)/;   // run on the provider's servers
  const str = (v) => (typeof v === 'string' ? v : v == null ? '' : JSON.stringify(v));
  function describe(tool, input) {
    input = input && typeof input === 'object' ? input : {};
    const c = { tool, kind: 'other', label: tool, what: '', text: '', hosts: [], wrote: [], programs: [], files: [], secrets: [], open: false };
    const command = typeof input.command === 'string' ? input.command : Array.isArray(input.command) ? input.command.join(' ') : typeof input.cmd === 'string' ? input.cmd : null;
    const path = input.file_path || input.notebook_path || input.path;
    if (command !== null && !/^mcp__/.test(tool)) {
      const { programs } = parseCommand(command);
      c.kind = 'command'; c.text = command; c.label = commandLabel(programs);
      c.programs = Array.from(new Set(programs.map((p) => p.name)));
      c.subs = programs.map((p) => p.name + (p.sub ? ' ' + p.sub : ''));
      c.hosts = Array.from(commandHosts(command, programs));
      c.secrets = commandSecrets(command, programs);
      c.what = str(input.description);
      c.open = input.run_in_background === true;
    } else if (HOSTED.test(tool)) {
      c.kind = 'hosted'; c.text = str(input.query || input.url || '');
      c.label = tool.replace(/^mcp__claude_ai_/, '').replace(/__/g, ' ');
    } else if (/^mcp__/.test(tool)) {
      const p = tool.split('__');
      c.kind = 'mcp'; c.label = 'MCP ' + p[1]; c.what = p.slice(2).join('__'); c.text = JSON.stringify(input);
      c.hosts = Array.from(urlHosts(c.text)); c.secrets = secretsIn(c.text.replace(/\\\\/g, '\\'));
    } else if (/fetch/i.test(tool) || typeof input.url === 'string') {
      c.kind = 'web'; c.text = str(input.url); c.hosts = Array.from(urlHosts(c.text));
    } else if (path || /^(Read|Write|Edit|MultiEdit|NotebookEdit|Glob|Grep|LS)$/.test(tool)) {
      c.kind = 'file'; c.text = str(path || input.pattern); if (path) c.files = [str(path)];
      if (/^(Read|Grep)$|read/i.test(tool)) c.secrets = secretsIn(' ' + c.text);
      const body = [input.content, input.new_string, input.new_source, ...(Array.isArray(input.edits) ? input.edits.map((e) => e && e.new_string) : [])].filter((x) => typeof x === 'string').join('\n');
      if (body) c.wrote = Array.from(urlHosts(body)).slice(0, 200);
    } else if (/^(Task|Agent)$/.test(tool)) {
      c.kind = 'agent'; c.label = 'Subagent'; c.text = str(input.description || '');
    } else c.text = str(input.description || input.query || '');
    c.text = c.text.slice(0, 4000);
    return c;
  }

  // ---------- the files ----------
  const when = (v) => { const t = typeof v === 'number' ? v * (v > 1e11 ? 1 : 1000) : Date.parse(v); return Number.isFinite(t) ? t / 1000 : null; };

  function createReader() {
    const calls = new Map(), prompts = [], sessions = new Map();
    const stats = { lines: 0, bad: 0 };
    let format = null, seq = 0, lastBash = null;
    const session = (id, t, more) => {
      id = id || 'unknown';
      let s = sessions.get(id);
      if (!s) { s = { id, agent: 'claude-code', t0: Infinity, t1: -Infinity, cwd: null, version: null }; sessions.set(id, s); }
      if (t !== null) { if (t < s.t0) s.t0 = t; if (t > s.t1) s.t1 = t; }
      for (const k of Object.keys(more || {})) if (more[k] && !s[k]) s[k] = String(more[k]);
      return s;
    };
    const add = (id, c) => { if (calls.has(id)) return calls.get(id); c.id = id; c.n = seq++; calls.set(id, c); return c; };

    function claude(o) {
      const t = when(o.timestamp);
      if (t === null || !o.message) return;
      const s = session(o.sessionId, t, { cwd: o.cwd, version: o.version });
      const content = o.message.content;
      const by = o.isSidechain || o.agentId ? 'subagent' : 'agent';
      if (typeof content === 'string') {
        if (o.type !== 'user' || o.isMeta || by === 'subagent') return;
        const bash = content.match(/^<bash-input>([\s\S]*?)<\/bash-input>/);
        if (bash) { lastBash = add('user-' + (o.uuid || seq), Object.assign(describe('Bash', { command: bash[1] }), { t0: t, t1: null, err: false, by: 'you', agent: s.agent, session: s.id })); return; }
        if (/^<bash-(stdout|stderr)>/.test(content)) { if (lastBash && lastBash.t1 === null) lastBash.t1 = t; return; }
        if (!/^\s*</.test(content)) prompts.push({ t, text: content.slice(0, 300), session: s.id });
        return;
      }
      if (!Array.isArray(content)) return;
      for (const p of content) {
        if (!p || typeof p !== 'object') continue;
        if (p.type === 'tool_use' && p.id) add(p.id, Object.assign(describe(String(p.name), p.input), { t0: t, t1: null, err: false, by, agent: s.agent, session: s.id, batch: o.message.id || null }));
        else if (p.type === 'server_tool_use' && p.id) add(p.id, Object.assign(describe(String(p.name), p.input), { kind: 'hosted', t0: t, t1: t, err: false, by, agent: s.agent, session: s.id }));
        else if (p.type === 'tool_result' && calls.has(p.tool_use_id)) {
          const c = calls.get(p.tool_use_id), r = o.toolUseResult;
          if (r && typeof r === 'object' && r.backgroundTaskId) c.open = true;
          if (c.t1 === null) c.t1 = t;
          if (p.is_error) c.err = true;
        } else if (p.type === 'text' && o.type === 'user' && !o.isMeta && by === 'agent' && typeof p.text === 'string' && !/^\s*</.test(p.text)) prompts.push({ t, text: p.text.slice(0, 300), session: s.id });
      }
    }

    // numbat: one record per line; events carry the action, and findings and summaries are skipped
    function numbat(o) {
      if (o.record_type !== 'event') return;
      const t = when(o.timestamp);
      if (t === null) return;
      const s = session(o.session_id, t, { cwd: o.project_path, version: o.cli_version });
      if (o.source_agent) s.agent = o.source_agent;
      const base = { t0: t, t1: null, err: false, by: o.sub_agent || o.sub_agent_id ? 'subagent' : 'agent', agent: s.agent, session: s.id };
      const id = o.tool_call_id ? s.id + '|' + o.tool_call_id : null;
      const type = String(o.event_type);
      if (type === 'prompt.user') { prompts.push({ t, text: str(o.content || o.content_preview).slice(0, 300), session: s.id }); return; }
      if (/\.result$/.test(type)) {
        const c = id && calls.get(id);
        if (c) { if (c.t1 === null) c.t1 = t; if (o.exit_code) c.err = true; }
        return;
      }
      if (!['tool.call', 'command.exec', 'file.read', 'file.write', 'file.delete', 'network.indicator'].includes(type)) return;
      let input = {};
      if (o.tool_input && !o.tool_input_truncated) { try { input = JSON.parse(o.tool_input); } catch (e) { /* keep the typed fields */ } }
      if (!input || typeof input !== 'object') input = {};
      if (o.command) input = Object.assign({}, input, { command: o.command });
      if (o.file_path && !input.file_path) input = Object.assign({}, input, { file_path: o.file_path });
      if (o.url && !input.url) input = Object.assign({}, input, { url: o.url });
      const tool = o.mcp_server ? 'mcp__' + o.mcp_server + '__' + (o.mcp_tool || '') : type === 'file.read' ? 'Read' : String(o.tool_name || type);
      const c = add(id || 'numbat-' + (o.event_id || seq), Object.assign(describe(tool, input), base));
      if (o.duration_ms && c.t1 === null) c.t1 = c.t0 + o.duration_ms / 1000;
      // several events can describe one call: keep every host and file they name
      if (o.url) for (const h of urlHosts(o.url)) if (!c.hosts.includes(h)) c.hosts.push(h);
    }

    function line(text) {
      if (!text || !text.trim()) return;
      stats.lines++;
      let o;
      try { o = JSON.parse(text); } catch (e) { stats.bad++; return; }
      if (!o || typeof o !== 'object') return;
      if (o.record_type && o.schema_version) { format = format || 'numbat'; numbat(o); } else if (o.type) { format = format || 'Claude Code'; claude(o); }
    }

    function finish() {
      const list = Array.from(calls.values()).sort((a, b) => a.t0 - b.t0 || a.n - b.n);
      list.forEach((c, i) => { c.i = i; if (c.t1 === null) { c.t1 = c.t0; c.open = c.kind !== 'file'; } if (c.t1 < c.t0) c.t1 = c.t0; });
      // Calls sent together are all stamped with the moment they were sent, but commands mostly run one after another.
      // s0 is the best guess at when each really began: when the one before it finished.
      const last = new Map();
      for (const c of list) {
        c.s0 = c.t0;
        if (!c.batch || c.kind !== 'command') continue;
        const b = c.session + c.batch, prev = last.get(b);
        if (prev && prev > c.s0 && prev <= c.t1) c.s0 = prev;
        if (!c.open) last.set(b, Math.max(prev || 0, c.t1));
      }
      prompts.sort((a, b) => a.t - b.t);
      return { format, calls: list, prompts, sessions: Array.from(sessions.values()).filter((s) => isFinite(s.t0)), stats };
    }
    return { line, finish };
  }

  const api = { createReader, describe, parseCommand, commandHosts, commandLabel, secretsIn, urlHosts };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.StrayAgentLog = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
