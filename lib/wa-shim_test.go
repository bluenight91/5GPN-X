package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

func buildTestClientHello(sni string) []byte {
	var ext bytes.Buffer
	if sni != "" {
		nameBytes := []byte(sni)
		listLen := 1 + 2 + len(nameBytes)
		var sniExt bytes.Buffer
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(listLen))
		sniExt.WriteByte(0x00)
		_ = binary.Write(&sniExt, binary.BigEndian, uint16(len(nameBytes)))
		sniExt.Write(nameBytes)
		_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))
		_ = binary.Write(&ext, binary.BigEndian, uint16(sniExt.Len()))
		ext.Write(sniExt.Bytes())
	}

	var hello bytes.Buffer
	hello.Write([]byte{0x03, 0x03})       // TLS 1.2
	hello.Write(make([]byte, 32))         // random
	hello.WriteByte(0)                    // session_id len
	hello.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher suites
	hello.Write([]byte{0x01, 0x00})       // compression methods
	_ = binary.Write(&hello, binary.BigEndian, uint16(ext.Len()))
	hello.Write(ext.Bytes())

	hsLen := hello.Len()
	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	hs.Write([]byte{byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)})
	hs.Write(hello.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestExtractTLSSNI(t *testing.T) {
	ch := buildTestClientHello("www.example.com")
	sni, complete, ok := extractTLSSNI(ch)
	if !complete || !ok || sni != "www.example.com" {
		t.Fatalf("got (%q, %v, %v), want (www.example.com, true, true)", sni, complete, ok)
	}

	// Truncated packet reports incomplete.
	_, complete, ok = extractTLSSNI(ch[:20])
	if complete || ok {
		t.Fatalf("truncated record: got complete=%v ok=%v, want false/false", complete, ok)
	}

	// Non-TLS traffic (WhatsApp Noise) reports complete=true, ok=false.
	_, complete, ok = extractTLSSNI([]byte("ED\x00\x01payload"))
	if !complete || ok {
		t.Fatalf("non-TLS: got complete=%v ok=%v, want true/false", complete, ok)
	}
}

func TestClassifyPrefix(t *testing.T) {
	if !classifyPrefix([]byte("ED\x00\x01")) {
		t.Fatal("expected ED prefix to classify as WhatsApp")
	}
	if !classifyPrefix([]byte("WA\x06\x03")) {
		t.Fatal("expected WA prefix to classify as WhatsApp")
	}
	if classifyPrefix([]byte{0x16, 0x03, 0x01, 0x00}) {
		t.Fatal("TLS ClientHello must not classify as WhatsApp")
	}
}

func TestDNSBlockedIPs(t *testing.T) {
	selfIP := netip.MustParseAddr("198.51.100.10")
	c := newDNSCache(nil, map[netip.Addr]struct{}{selfIP: {}}, 60*time.Second)
	for _, blocked := range []string{"127.0.0.1", "10.0.0.1", "172.22.0.5", "192.168.1.1", "198.51.100.10", "0.0.0.0"} {
		if !c.isBlockedIP(netip.MustParseAddr(blocked)) {
			t.Fatalf("expected %s to be blocked", blocked)
		}
	}
	if c.isBlockedIP(netip.MustParseAddr("93.184.216.34")) {
		t.Fatal("expected public IPv4 93.184.216.34 to be allowed")
	}
}

func TestRelaySpliceRoundTrip(t *testing.T) {
	c1, c2 := net.Pipe()
	u1, u2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	defer u1.Close()
	defer u2.Close()

	// Upstream echoes the full 11-byte stream ("HELLO-WORLD") and closes.
	go func() {
		defer u2.Close()
		buf := make([]byte, 11)
		n, _ := io.ReadFull(u2, buf)
		_, _ = u2.Write(append([]byte("ECHO:"), buf[:n]...))
	}()

	go func() {
		defer c2.Close()
		defer u1.Close()
		relaySplice(c2, u1, []byte("HELLO-"))
	}()

	_, _ = c1.Write([]byte("WORLD"))
	buf := make([]byte, 64)
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c1.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "ECHO:HELLO-WORLD" {
		t.Fatalf("got %q, want ECHO:HELLO-WORLD", string(buf[:n]))
	}
}

func BenchmarkExtractTLSSNI(b *testing.B) {
	ch := buildTestClientHello("rr5---sn-ogueln7s.googlevideo.com")
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		sni, _, ok := extractTLSSNI(ch)
		if !ok || sni == "" {
			b.Fatal("unexpected parse failure")
		}
	}
}
