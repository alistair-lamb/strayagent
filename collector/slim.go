package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
)

// How much of a connection's contents is kept, each way. The names strayagent looks for (TLS, QUIC, HTTP) are all in
// the opening packets; after that only sizes and times matter.
const (
	openingPackets = 16
	openingBytes   = 24 << 10
)

type way struct { // one direction of one connection
	src, dst     [16]byte
	sport, dport uint16
	proto        byte
}
type sent struct{ packets, bytes int }

// slim copies a pcap, cutting each packet down to its headers once its connection has had its say. Every packet keeps
// its time and its real size, so nothing strayagent counts changes. Name lookups stay whole.
func slim(in io.Reader, out io.Writer) error {
	r, w := bufio.NewReaderSize(in, 1<<20), bufio.NewWriterSize(out, 1<<20)
	head := make([]byte, 24)
	if _, err := io.ReadFull(r, head); err != nil {
		return err
	}
	var order binary.ByteOrder = binary.LittleEndian
	switch binary.BigEndian.Uint32(head) {
	case 0xd4c3b2a1, 0x4d3cb2a1:
	case 0xa1b2c3d4, 0xa1b23c4d:
		order = binary.BigEndian
	default:
		return errors.New("RustNet wrote something other than a pcap")
	}
	link := order.Uint32(head[20:]) & 0x0fffffff
	if _, err := w.Write(head); err != nil {
		return err
	}
	seen := map[way]*sent{}
	rec, buf := make([]byte, 16), make([]byte, 0, 1<<16)
	for {
		if _, err := io.ReadFull(r, rec); err != nil {
			break // the end, or a last packet cut short
		}
		n := int(order.Uint32(rec[8:]))
		if n > 1<<20 {
			break
		}
		if cap(buf) < n {
			buf = make([]byte, 0, n)
		}
		p := buf[:n]
		if _, err := io.ReadFull(r, p); err != nil {
			break
		}
		if order.Uint32(rec[12:]) == 0 {
			order.PutUint32(rec[12:], uint32(n))
		}
		keep := keepOf(p, link, seen)
		order.PutUint32(rec[8:], uint32(keep))
		if _, err := w.Write(rec); err != nil {
			return err
		}
		if _, err := w.Write(p[:keep]); err != nil {
			return err
		}
	}
	return w.Flush()
}

// keepOf says how many bytes of a packet to keep.
func keepOf(p []byte, link uint32, seen map[way]*sent) int {
	at := 0
	if link == 149 || link == 258 { // macOS puts its own header, with the program's name, in front of the frame
		if len(p) < 108 {
			return len(p)
		}
		h := binary.LittleEndian.Uint32(p)
		if h < 108 || int64(h) >= int64(len(p)) {
			return min(len(p), 128)
		}
		link, at = binary.LittleEndian.Uint32(p[8:]), int(h)
	}
	unknown := min(len(p), at+128)
	switch link {
	case 1:
		t := at + 12
		for t+2 <= len(p) && (binary.BigEndian.Uint16(p[t:]) == 0x8100 || binary.BigEndian.Uint16(p[t:]) == 0x88a8 || binary.BigEndian.Uint16(p[t:]) == 0x9100) {
			t += 4
		}
		at = t + 2
	case 113:
		at += 16
	case 276:
		at += 20
	case 0, 108:
		at += 4
	case 12, 14, 101, 228, 229:
	default:
		return unknown
	}
	if at+20 > len(p) {
		return len(p)
	}
	var k way
	var l4 int
	switch p[at] >> 4 {
	case 4:
		if p[at+6]&0x1f != 0 || p[at+7] != 0 { // the rest of a split packet: no ports in it
			return unknown
		}
		k.proto, l4 = p[at+9], at+int(p[at]&15)*4
		copy(k.src[:], p[at+12:at+16])
		copy(k.dst[:], p[at+16:at+20])
	case 6:
		if at+40 > len(p) {
			return len(p)
		}
		k.proto, l4 = p[at+6], at+40
		copy(k.src[:], p[at+8:at+24])
		copy(k.dst[:], p[at+24:at+40])
	default:
		return unknown
	}
	if l4+8 > len(p) || k.proto != 6 && k.proto != 17 {
		return unknown
	}
	k.sport, k.dport = binary.BigEndian.Uint16(p[l4:]), binary.BigEndian.Uint16(p[l4+2:])
	for _, port := range []uint16{k.sport, k.dport} {
		switch port {
		case 53, 88, 137, 5353, 5355:
			return len(p)
		}
	}
	body := l4 + 8
	if k.proto == 6 {
		if l4+20 > len(p) {
			return len(p)
		}
		body = l4 + int(p[l4+12]>>4)*4
		if p[l4+13]&2 != 0 { // a new connection on the same ports
			delete(seen, k)
		}
	}
	if body >= len(p) {
		return len(p)
	}
	s := seen[k]
	if s == nil {
		s = &sent{}
		seen[k] = s
	}
	if s.packets < openingPackets && s.bytes < openingBytes {
		s.packets++
		s.bytes += len(p) - body
		return min(len(p), body+openingBytes)
	}
	return min(len(p), body+2) // two bytes, so it still reads as a packet that carried something
}
