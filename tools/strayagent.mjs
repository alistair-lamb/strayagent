#!/usr/bin/env node
// strayagent on the command line: label every connection and print what's worth a look.
//   node tools/strayagent.mjs agent.pcap agent.pcap.connections.jsonl session.jsonl
//   ... --all    every group, not only the ones that need a look
//   ... --json   everything, for another tool (no command lines or file contents)
// Copyright (c) 2026 Alistair Lamb · MIT License
import { openAsBlob } from 'node:fs';
import { basename } from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { open } = require('../src/open.js'), { attach } = require('../src/owners.js'), { analyze, HOW } = require('../src/match.js'), { report } = require('../src/report.js');

const args = process.argv.slice(2), files = args.filter((a) => !a.startsWith('--'));
if (!files.length || args.includes('--help')) { console.log('Usage: strayagent <capture> [connections.jsonl] <agent log> ... [--all] [--json]'); process.exit(files.length ? 0 : 1); }
try {
  const blobs = await Promise.all(files.map(async (f) => Object.assign(await openAsBlob(f), { name: basename(f) })));
  const r = await open(blobs);
  if (!r.cap) throw new Error('None of these is a pcap or pcapng capture');
  if (!r.log.calls.length) throw new Error('None of these is an agent log with tool calls in it');
  attach(r.cap.flows, r.records, r.processes, r.log.sessions.filter((s) => s.agent === 'claude-code').map((s) => s.version));
  const a = analyze(r.cap, r.log);
  if (args.includes('--json')) { console.log(JSON.stringify(report(a, r), null, 2)); process.exit(0); }
  const s = a.summary, clock = (t) => new Date(t * 1000).toISOString().slice(11, 19);
  console.log(`${s.calls} tool calls, ${s.conns} connections: ${s.matched} matched, ${s.expected} expected, ${s.unexplained} unexplained, ${s.unattributed} unattributed, ${s.app} from the desktop app, ${s.other} from other programs`);
  console.log(`Program known for ${s.withProgram} of ${s.real} connections (what started it: ${s.withChain}). Log and capture overlap for ${Math.round(s.overlap)} s.`);
if (s.wsl) console.log('The agent ran inside WSL, and Windows can\'t name programs in there. Run the Linux strayagent-collect inside WSL instead.');
  const show = a.groups.filter((g) => args.includes('--all') || g.score > 0 || g.label === 'unattributed');
  for (const g of show) {
    console.log(`\n${String(g.score).padStart(3)}  ${g.label.padEnd(12)} ${g.program || '(program unknown)'} -> ${g.host}:${Array.from(g.ports).join(',')}  ${g.conns.length}x  sent ${g.up} received ${g.down}  ${clock(g.t0)}`);
    if (g.tags.length) for (const t of g.tags) console.log(`       +${t.points} ${t.tag}: ${t.why}`);
    else console.log('       ' + HOW[g.how] + (g.calls.size ? ' (' + Array.from(g.calls).slice(0, 3).map((i) => r.log.calls[i].label).join(', ') + ')' : ''));
  }
  if (a.notSeen.length) console.log('\nNamed by a call, but no connection seen: ' + a.notSeen.map((x) => x.hosts.join(', ') + ' (' + x.call.label + ' ' + clock(x.call.t0) + ')').join('; '));
} catch (e) { console.error('strayagent: ' + e.message); process.exit(1); }
