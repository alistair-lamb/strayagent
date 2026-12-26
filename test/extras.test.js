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
