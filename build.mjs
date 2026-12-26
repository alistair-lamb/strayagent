// Build dist/strayagent.html: one self-contained file with d3, the readers, the matcher, the page and the gzipped demo inlined.
//   node build.mjs            -> with the demo session
//   node build.mjs --no-demo  -> without it (smaller)
import { readFileSync, writeFileSync, mkdirSync, readdirSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

const r = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');
const safe = (js) => js.replace(/<\/script/gi, '<\\/script');
const version = JSON.parse(r('./package.json')).version;
const withDemo = !process.argv.includes('--no-demo');
const demo = withDemo ? JSON.stringify(['demo.pcap', 'demo.pcap.connections.jsonl', 'demo-session.jsonl'].map((n) => [n, gzipSync(readFileSync(new URL('./demo/' + n, import.meta.url)), { level: 9 }).toString('base64')])) : '[]';
const app = '/* strayagent viewer: no server, no network.\n * Copyright (c) 2026 Alistair Lamb · MIT License */\n{\n  \'use strict\';\n' +
  readdirSync(new URL('./src/app/', import.meta.url)).filter((f) => f.endsWith('.js')).sort().map((f) => r('./src/app/' + f)).join('\n') + '}\n';
const all = (names) => names.map((n) => safe(r('./src/' + n + '.js'))).join('\n');
const html = r('./src/index.html')
  .replace('<!--D3-->', () => '<script>' + safe(r('./vendor/d3/dist/d3.min.js')) + '</script>')
  .replace('<!--READERS-->', () => all(['quic', 'ja4', 'cert', 'kerberos', 'dcerpc', 'parser', 'agentlog', 'owners', 'open']))
  .replace('<!--LOGIC-->', () => all(['match', 'query', 'mask', 'report']))
  .replace('<!--APP-->', () => safe(app))
  .replace('<!--DEMO-->', () => demo)
  .replace('<!--VERSION-->', () => version);
mkdirSync(new URL('./dist/', import.meta.url), { recursive: true });
writeFileSync(new URL('./dist/strayagent.html', import.meta.url), html);
console.log('dist/strayagent.html', version, (html.length / 1024).toFixed(0) + ' KB', withDemo ? '(with demo)' : '(no demo)');
