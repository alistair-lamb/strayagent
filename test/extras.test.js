const test = require('node:test'), assert = require('node:assert');
const { compile } = require('../src/query.js'), { mask } = require('../src/mask.js'), { createReader } = require('../src/agentlog.js'), { analyze } = require('../src/match.js');
const c = { host: 'api.github.com', named: ['api.github.com'], ip: '192.0.2.1', port: 443, proc: { name: 'node' }, call: null, label: 'unexplained', level: 'high', tags: [{ tag: 'raw-ip' }], score: 70, up: 20000, down: 10 };
test('the filter', () => {
  for (const [q, want] of [['host:*github*', true], ['host:github.com', false], ['github', true], ['!program:node', false], ['is:unexplained score>=70', true], ['sent>10k', true], ['sent>1M', false], ['tag:raw-ip port:443', true], ['program:curl,node', true], ['port:80', false]]) assert.equal(compile(q)(c), want, q);
  assert.throws(() => compile('nope:1')); assert.throws(() => compile('constructor:1')); assert.throws(() => compile('host>3'));
});
test('passwords and tokens are masked, ordinary text is not', () => {
  for (const [t, hidden] of [['curl -H "Authorization: Bearer abcdef1234567890"', 'abcdef1234567890'], ['API_KEY=hunter2hunter2 node x.js', 'hunter2hunter2'], ['git clone https://al:s3cretpw@git.example/x', 's3cretpw'], ['export GH=ghp_abcdefghij0123456789', 'ghp_abcdefghij'], ['mysql --password=letmein9', 'letmein9']]) assert.ok(!mask(t).includes(hidden), t);
  for (const t of ['npm run build && git push origin main', 'cat /home/sam/orders/src/index.ts', 'curl https://api.example.com/v1/items?page=2']) assert.equal(mask(t), t);
});
test('odd names in a log break nothing', () => {
  const r = createReader();
  for (const name of ['constructor', '__proto__', 'toString']) r.line(JSON.stringify({ type: 'assistant', sessionId: name, timestamp: '2026-01-01T00:00:00Z', message: { content: [{ type: 'tool_use', id: name, name, input: { command: name + ' x && __proto__' } }] } }));
  for (const o of [null, 1, [], {}, { type: 'assistant' }, { type: 'user', timestamp: 'x' }, { type: 'assistant', timestamp: '2026-01-01T00:00:00Z', message: { content: [null, 5, { type: 'tool_use' }] } }]) r.line(JSON.stringify(o));
  r.line(JSON.stringify({ record_type: 'event', schema_version: '1', source_agent: 'constructor', session_id: 'q', event_type: 'command.exec', command: 'x', timestamp: '2026-01-01T00:00:01Z' }));
  const log = r.finish(), t = log.calls[0].t0;
  const f = { id: 0, proto: 6, c: '10.0.0.1', cp: 1, s: '203.0.113.1', sp: 443, first: t, last: t, bc: 1, bs: 1, sni: 'x.example', http: null, proc: { name: 'toString', pid: 1, chain: null } };
  assert.equal(analyze({ flows: [f], names: {}, meta: { start: t, end: t } }, log).conns.length, 1);
});
// strayagent-collect's zip, made here by hand: one packed file, one stored
const fs = require('node:fs'), path = require('node:path'), zlib = require('node:zlib');
function zip(files) {
  const parts = [], dir = []; let at = 0;
  for (const [name, data, packed] of files) {
    const body = packed ? zlib.deflateRawSync(data) : data, n = Buffer.from(name), l = Buffer.alloc(30), c = Buffer.alloc(46);
    l.writeUInt32LE(0x04034b50, 0); l.writeUInt16LE(packed ? 8 : 0, 8); l.writeUInt16LE(n.length, 26);
    c.writeUInt32LE(0x02014b50, 0); c.writeUInt16LE(packed ? 8 : 0, 10); c.writeUInt32LE(body.length, 20); c.writeUInt32LE(data.length, 24); c.writeUInt16LE(n.length, 28); c.writeUInt32LE(at, 42);
    parts.push(l, n, body); dir.push(c, n); at += 30 + n.length + body.length;
  }
  const d = Buffer.concat(dir), e = Buffer.alloc(22); e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(files.length, 8); e.writeUInt16LE(files.length, 10); e.writeUInt32LE(d.length, 12); e.writeUInt32LE(at, 16);
  return Buffer.concat([...parts, d, e]);
}
test('one zip opens the same as the files inside it', async () => {
  const { open } = require('../src/open.js'), read = (n) => fs.readFileSync(path.join(__dirname, '..', 'demo', n)), names = ['demo.pcap', 'demo.pcap.connections.jsonl', 'demo-session.jsonl'];
  const apart = await open(names.map((n) => new File([read(n)], n)));
  const z = zip([[names[0], read(names[0]), true], [names[1], read(names[1]), false], [names[2], read(names[2]), true], ['about.json', Buffer.from('{\n "began": 1\n}'), true]]);
  const one = await open([new File([z], 'x.zip')]);
  assert.equal(one.cap.flows.length, apart.cap.flows.length); assert.deepEqual(one.log.calls, apart.log.calls); assert.equal(one.records.length, apart.records.length); assert.deepEqual(one.got, apart.got);
  await assert.rejects(open([new File([z.subarray(0, z.length - 30)], 'x.zip')]), /cut short/);
});
test('program names are the same on every system', () => {
  const { readRecord } = require('../src/owners.js');
  const rec = (process_name, process_executable) => readRecord({ protocol: 'TCP', local_addr: '10.0.0.1:1', remote_addr: '203.0.113.1:443', first_seen: '2026-01-01T00:00:00Z', last_seen: '2026-01-01T00:00:01Z', pid: 5, process_name, process_executable }).proc.name;
  assert.equal(rec('curl.exe', 'C:\\Windows\\System32\\curl.exe'), 'curl');
  assert.equal(rec('2.1.40', '/Users/sam/.local/share/claude/versions/2.1.40'), 'claude');
  assert.equal(rec('2.1.40', '/opt/other/2.1.40'), '2.1.40');
});
