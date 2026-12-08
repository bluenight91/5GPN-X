package main

import (
	"bytes"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestSelectBackendIPv4RejectsIPv6OnlyResults(t *testing.T) {
	backendIP, ok := selectBackendIPv4([]net.IP{
		net.ParseIP("2001:db8::443"),
		net.ParseIP("2606:4700:4700::1111"),
	})
	if ok {
		t.Fatalf("selectBackendIPv4 returned %s, want no IPv4 backend", backendIP)
	}
}

func TestSelectBackendIPv4ChoosesFirstIPv4Result(t *testing.T) {
	backendIP, ok := selectBackendIPv4([]net.IP{
		net.ParseIP("2001:db8::443"),
		net.ParseIP("203.0.113.10"),
		net.ParseIP("198.51.100.8"),
	})
	if !ok {
		t.Fatalf("selectBackendIPv4 returned ok=false")
	}
	if got, want := backendIP.String(), "203.0.113.10"; got != want {
		t.Fatalf("selectBackendIPv4 returned %s, want %s", got, want)
	}
}

func TestExtractSNIDoesNotMutateInitialPacket(t *testing.T) {
	packetHex := strings.Join([]string{
		"cf00000001080917f0960e7069db082640383fefc89e550041f1f3ee73e46d4b9708ecf630c4e0829991b650053db2713fce0ddae02cdf6ffe8a19a9b150bd70b63218aa13acb656c815276a16ae84b68f7ecdde2eed55e3ba0587edaba42f58e5661603b625ca1caec6d1b637e70cc6958f775bb41ffc4026c4f260a867e0c104fea23ed0fb4d3eb575cd41786a38d60f193d4dbdf7deb402bd1ea338e9f989ece0b1200ae500a5b3e13742cff7d362859fee0d6d7636649f97cec2bda186a4794d1f191cb47e0c9d11d8e6fbd6bfef611dcaff93afeb0c88a7782ee5f7550dc1c7f285033b95d1c36e794f56f9028a691a2994e5d8d27c9972bb41dfea7a8c32300603ef0d5a6e5fa8746d4f8fa1678596b3046c444cb5dc06617065f4298a4e12a4fa7a27dde2209ea6c91e991a9d8bcb350786c04ddb3549b27fe0cefdf2e1eb468144c37bb443a8b26d2024cccedf65c2ec73e1124ed91e9bb8cb3a35b2964b90547886597619b5b8bec4b6d567f1742298fd8542e9e6c0fdb769f5fe9d5284442c8b22a80e182e44f65d6b96e34744bccd1cb538960ee3afaffb2b8cb9205131dd62ff7dccbd1a547baa7ace2a07305cd3be2118fe26a1a889e2a606f27f5ec171488974c0befd79997adfdec0388928834c5011418370ac1e027bd3ecda56c4b00ebb676ca450b8fdf41136e70df75bc84484e9210484ce81390d1f2feb2ed3be5d54127b8bf309",
		"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
	}, "")
	packet, err := hex.DecodeString(packetHex)
	if err != nil {
		t.Fatalf("decode packet: %v", err)
	}
	original := append([]byte(nil), packet...)

	sni, ok := extractSNI(packet)
	if !ok {
		t.Fatalf("extractSNI returned ok=false")
	}
	if sni != "www.google.com" {
		t.Fatalf("extractSNI returned %q, want %q", sni, "www.google.com")
	}
	if !bytes.Equal(packet, original) {
		t.Fatalf("extractSNI mutated the packet")
	}
}

func TestFragmentedClientHelloReassembly(t *testing.T) {
	// Simulate a Post-Quantum ClientHello where SNI is placed after a large extension
	// split across two CRYPTO frames (offset 0 and offset 600).
	var hello bytes.Buffer
	hello.Write([]byte{0x03, 0x03})
	hello.Write(make([]byte, 32))
	hello.WriteByte(0)
	hello.Write([]byte{0x00, 0x02, 0x13, 0x01})
	hello.Write([]byte{0x01, 0x00})

	var exts bytes.Buffer
	// Large fake PQ key_share extension (700 bytes) before SNI
	exts.Write([]byte{0x00, 0x33, 0x02, 0xbc})
	exts.Write(make([]byte, 700))
	// SNI extension for video.example.com
	sni := "video.example.com"
	sniExtLen := 2 + 1 + 2 + len(sni)
	exts.Write([]byte{0x00, 0x00, byte(sniExtLen >> 8), byte(sniExtLen)})
	listLen := 1 + 2 + len(sni)
	exts.Write([]byte{byte(listLen >> 8), byte(listLen), 0x00, byte(len(sni) >> 8), byte(len(sni))})
	exts.WriteString(sni)

	hello.Write([]byte{byte(exts.Len() >> 8), byte(exts.Len())})
	hello.Write(exts.Bytes())

	var hs bytes.Buffer
	hsLen := hello.Len()
	hs.WriteByte(0x01)
	hs.Write([]byte{byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)})
	hs.Write(hello.Bytes())
	full := hs.Bytes()

	// Split at 600 bytes: first fragment alone lacks SNI.
	if got, ok := extractSNIFromClientHello(full[:600]); ok {
		t.Fatalf("expected truncated first fragment to fail, got %q", got)
	}
	reassembled := reassembleCrypto(map[uint64][]byte{
		0:   full[:600],
		600: full[600:],
	})
	got, ok := extractSNIFromClientHello(reassembled)
	if !ok || got != sni {
		t.Fatalf("reassembled SNI = (%q, %v), want (%q, true)", got, ok, sni)
	}
}

func BenchmarkShardLookup(b *testing.B) {
	ap := netip.MustParseAddrPort("172.22.1.5:54321")
	m := &SessionManager{}
	for i := range m.shards {
		m.shards[i].sessions = make(map[netip.AddrPort]*Session, 16)
	}
	sess := &Session{clientAddr: ap}
	m.shards[shardIndex(ap)].sessions[ap] = sess
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s := m.getSession(ap)
		if s == nil {
			b.Fatal("miss")
		}
		s.lastSeen.Store(1700000000)
	}
}
