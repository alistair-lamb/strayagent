const test = require('node:test'), assert = require('node:assert'), fs = require('node:fs'), path = require('node:path');
const { parse } = require('../src/parser.js');
// the demo capture as a pcapng, with RustNet's comments on its packets
function toPcapng(pcap, comment) {
  const d = new DataView(pcap.buffer, pcap.byteOffset, pcap.length), out = [];
  const block = (type, body) => { const n = 12 + body.length, b = Buffer.alloc(n); b.writeUInt32LE(type, 0); b.writeUInt32LE(n, 4); body.copy(b, 8); b.writeUInt32LE(n, n - 4); out.push(b); };
  const pad = (b) => Buffer.concat([b, Buffer.alloc((4 - (b.length % 4)) % 4)]);
  block(0x0a0d0d0a, Buffer.from('4d3c2b1a01000000ffffffffffffffff', 'hex')); block(1, Buffer.from('0100000000000400', 'hex'));
  for (let p = 24, i = 0; p + 16 <= pcap.length && i < 400; i++) {
    const n = d.getUint32(p + 8, true), us = BigInt(d.getUint32(p, true)) * 1000000n + BigInt(d.getUint32(p + 4, true)), h = Buffer.alloc(20), c = Buffer.from(comment), o = Buffer.alloc(4);
    h.writeUInt32LE(Number(us >> 32n), 4); h.writeUInt32LE(Number(us & 0xffffffffn), 8); h.writeUInt32LE(n, 12); h.writeUInt32LE(d.getUint32(p + 12, true), 16); o.writeUInt16LE(1, 0); o.writeUInt16LE(c.length, 2);
    block(6, Buffer.concat([h, pad(Buffer.from(pcap.subarray(p + 16, p + 16 + n))), o, pad(c), Buffer.alloc(4)]));
    p += 16 + n;
  }
  return Buffer.concat(out);
}
const demo = fs.readFileSync(path.join(__dirname, '..', 'demo', 'demo.pcap'));
const buf = (b) => b.buffer.slice(b.byteOffset, b.byteOffset + b.length);
test('process names come out of packet comments', () => {
  const r = parse(buf(toPcapng(demo, 'rustnet process=curl pid=42 ppid=7 uid=0 attr=ebpf-exact app=HTTPS sni=a.example')));
  assert.ok(r.flows.length > 3);
  assert.deepEqual([r.flows[0].proc.name, r.flows[0].proc.pid, r.flows[0].proc.ppid], ['curl', 42, 7]);
});
test('other comments are left alone', () => { assert.equal(parse(buf(toPcapng(demo, 'process=curl pid=42, typed by hand'))).flows[0].proc, null); });
test('names and hosts are read from the demo', () => { const r = parse(buf(demo)); assert.ok(r.flows.some((f) => f.sni === 'cdn.pkg-metrics.example')); assert.ok(Object.values(r.names).flat().includes('registry.npmjs.org')); });
