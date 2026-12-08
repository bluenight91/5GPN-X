// quic-proxy.go - High-performance QUIC v1/v2 SNI transparent proxy.
// Listens on UDP :443, extracts SNI from QUIC Initial packets (RFC 9000 v1 &
// RFC 9369 v2, including multi-packet Post-Quantum fragmented ClientHello),
// resolves IPv4 through an in-process singleflight TTL DNS cache, and forwards
// UDP datagrams with a zero-allocation, lock-sharded hot path.
//
// Pure Go standard library only (no external deps).
// Build: go build -ldflags="-s -w" -o quic-proxy quic-proxy.go
// Run:   ./quic-proxy -l :443 -a 172.22.0.0/16 -resolver 127.0.0.1:53

package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"flag"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	quicVersion1        = 0x00000001
	quicVersion2        = 0x6b3343cf
	initialPacketTypeV1 = 0x00 // bits 4-5 = 00 (RFC 9000)
	initialPacketTypeV2 = 0x01 // bits 4-5 = 01 (RFC 9369)
	initialSaltV1       = "\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a"
	initialSaltV2       = "\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9"
	tagSize             = 16

	numShards          = 64
	backendReadBufSize = 4096 // QUIC WAN packets fit well within 4KB (16x less RAM than 65KB/session)
	maxPendingClients  = 256
	maxPendingPackets  = 6
	maxPendingCrypto   = 8192
	setupWorkerCount   = 16
	setupQueueSize     = 256
)

var (
	listenAddr   = flag.String("l", ":443", "Listen address (UDP)")
	allowCIDR    = flag.String("a", "", "Optional comma-separated allowed client CIDRs")
	resolverAddr = flag.String("resolver", "", "Optional IPv4 DNS resolver ip[:port] (default system /etc/resolv.conf)")
	selfIPsFlag  = flag.String("self-ips", "", "Optional comma-separated self IPs to reject (loop guard)")
	idleTimeout  = flag.Duration("idle-timeout", 180*time.Second, "UDP session idle timeout")
	maxSessions  = flag.Int("max-sessions", 4096, "Maximum concurrent UDP sessions")
	dnsTTL       = flag.Duration("dns-ttl", 60*time.Second, "Minimum DNS cache TTL")
	debug        = flag.Bool("debug", false, "Enable debug logging")
)

type Session struct {
	clientAddr  netip.AddrPort
	backendConn *net.UDPConn
	lastSeen    atomic.Int64 // coarse unix seconds
}

type sessionShard struct {
	mu       sync.RWMutex
	sessions map[netip.AddrPort]*Session
}

type pendingHandshake struct {
	packets [][]byte
	crypto  map[uint64][]byte
	total   int
	created int64
}

type setupJob struct {
	clientAddr netip.AddrPort
	data       []byte
}

type dnsEntry struct {
	ip      net.IP
	expires int64
}

type dnsFlight struct {
	done chan struct{}
	ip   net.IP
}

type dnsResolver struct {
	resolverAddr string
	selfIPs      map[netip.Addr]struct{}
	minTTL       time.Duration
	maxTTL       time.Duration

	mu      sync.RWMutex
	cache   map[string]dnsEntry
	fmu     sync.Mutex
	flights map[string]*dnsFlight
}

func newDNSResolver(addr string, selfIPs map[netip.Addr]struct{}, minTTL time.Duration) *dnsResolver {
	if minTTL < 10*time.Second {
		minTTL = 10 * time.Second
	}
	return &dnsResolver{
		resolverAddr: addr,
		selfIPs:      selfIPs,
		minTTL:       minTTL,
		maxTTL:       300 * time.Second,
		cache:        make(map[string]dnsEntry, 1024),
		flights:      make(map[string]*dnsFlight),
	}
}

func (d *dnsResolver) isBlocked(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return true
	}
	if _, ok := d.selfIPs[ip]; ok {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func (d *dnsResolver) lookupIPv4(ctx context.Context, host string) (net.IP, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil, false
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if d.isBlocked(a) {
			return nil, false
		}
		b := a.Unmap().As4()
		return net.IP(b[:]), true
	}

	now := time.Now().Unix()
	d.mu.RLock()
	if ent, ok := d.cache[host]; ok && now < ent.expires {
		ip := ent.ip
		d.mu.RUnlock()
		return ip, true
	}
	d.mu.RUnlock()

	d.fmu.Lock()
	if fl, ok := d.flights[host]; ok {
		d.fmu.Unlock()
		select {
		case <-fl.done:
			return fl.ip, fl.ip != nil
		case <-ctx.Done():
			return nil, false
		}
	}
	fl := &dnsFlight{done: make(chan struct{})}
	d.flights[host] = fl
	d.fmu.Unlock()

	ip := d.doLookup(ctx, host)
	if ip != nil {
		d.mu.Lock()
		if len(d.cache) > 16384 {
			for k, v := range d.cache {
				if now >= v.expires || len(d.cache) > 12288 {
					delete(d.cache, k)
				}
			}
		}
		d.cache[host] = dnsEntry{
			ip:      ip,
			expires: time.Now().Add(d.minTTL).Unix(),
		}
		d.mu.Unlock()
	}

	fl.ip = ip
	close(fl.done)
	d.fmu.Lock()
	delete(d.flights, host)
	d.fmu.Unlock()
	return ip, ip != nil
}

func (d *dnsResolver) doLookup(ctx context.Context, host string) net.IP {
	res := net.DefaultResolver
	if d.resolverAddr != "" {
		target := d.resolverAddr
		if _, _, err := net.SplitHostPort(target); err != nil {
			target = net.JoinHostPort(strings.Trim(target, "[]"), "53")
		}
		res = &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, _, _ string) (net.Conn, error) {
				dialer := net.Dialer{Timeout: 2 * time.Second}
				return dialer.DialContext(dctx, "udp", target)
			},
		}
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	addrs, err := res.LookupNetIP(qctx, "ip4", host)
	cancel()
	if err != nil || len(addrs) == 0 {
		return nil
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if d.isBlocked(a) {
			continue
		}
		b := a.Unmap().As4()
		ips = append(ips, net.IP(b[:]))
	}
	if ip, ok := selectBackendIPv4(ips); ok {
		return ip
	}
	return nil
}

type SessionManager struct {
	shards      [numShards]sessionShard
	listener    *net.UDPConn
	dns         *dnsResolver
	allowCIDRs  []netip.Prefix
	maxSessions int64
	activeCount atomic.Int64
	nowUnix     atomic.Int64

	pendingMu sync.Mutex
	pending   map[netip.AddrPort]*pendingHandshake

	setupCh chan setupJob
	bufPool sync.Pool
}

func newSessionManager(conn *net.UDPConn, dns *dnsResolver, allow []netip.Prefix, maxSess int) *SessionManager {
	m := &SessionManager{
		listener:    conn,
		dns:         dns,
		allowCIDRs:  allow,
		maxSessions: int64(maxSess),
		pending:     make(map[netip.AddrPort]*pendingHandshake, 64),
		setupCh:     make(chan setupJob, setupQueueSize),
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, backendReadBufSize)
				return &b
			},
		},
	}
	m.nowUnix.Store(time.Now().Unix())
	for i := range m.shards {
		m.shards[i].sessions = make(map[netip.AddrPort]*Session, 32)
	}
	for i := 0; i < setupWorkerCount; i++ {
		go m.setupWorker()
	}
	go m.clockAndGCLoop()
	return m
}

func shardIndex(ap netip.AddrPort) uint32 {
	b := ap.Addr().As16()
	var h uint32 = 2166136261
	h = (h ^ uint32(b[12])) * 16777619
	h = (h ^ uint32(b[13])) * 16777619
	h = (h ^ uint32(b[14])) * 16777619
	h = (h ^ uint32(b[15])) * 16777619
	p := ap.Port()
	h = (h ^ uint32(p&0xff)) * 16777619
	h = (h ^ uint32(p>>8)) * 16777619
	return h & (numShards - 1)
}

func (m *SessionManager) isAllowed(ap netip.AddrPort) bool {
	if len(m.allowCIDRs) == 0 {
		return true
	}
	ip := ap.Addr().Unmap()
	for _, p := range m.allowCIDRs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (m *SessionManager) getSession(ap netip.AddrPort) *Session {
	sh := &m.shards[shardIndex(ap)]
	sh.mu.RLock()
	sess := sh.sessions[ap]
	sh.mu.RUnlock()
	return sess
}

func (m *SessionManager) setupWorker() {
	for job := range m.setupCh {
		m.handleNewSession(job.data, job.clientAddr)
	}
}

func (m *SessionManager) handleNewSession(data []byte, clientAddr netip.AddrPort) {
	// Re-check if another worker already established the session.
	if sess := m.getSession(clientAddr); sess != nil {
		sess.lastSeen.Store(m.nowUnix.Load())
		_, _ = sess.backendConn.Write(data)
		return
	}

	sni, packetsToSend, ok := m.extractOrReassembleSNI(clientAddr, data)
	if !ok || sni == "" {
		return
	}

	backendIP, ok := m.dns.lookupIPv4(context.Background(), sni)
	if !ok {
		if *debug {
			log.Printf("[%s] DNS lookup failed for '%s'", clientAddr, sni)
		}
		return
	}

	if m.activeCount.Load() >= m.maxSessions {
		if *debug {
			log.Printf("[%s] max sessions (%d) reached, drop", clientAddr, m.maxSessions)
		}
		return
	}

	backendAddr := &net.UDPAddr{IP: backendIP, Port: 443}
	bc, err := net.DialUDP("udp4", nil, backendAddr)
	if err != nil {
		if *debug {
			log.Printf("[%s] DialUDP to %s error: %v", clientAddr, backendAddr, err)
		}
		return
	}

	now := m.nowUnix.Load()
	sess := &Session{
		clientAddr:  clientAddr,
		backendConn: bc,
	}
	sess.lastSeen.Store(now)

	sh := &m.shards[shardIndex(clientAddr)]
	sh.mu.Lock()
	if existing, exists := sh.sessions[clientAddr]; exists {
		sh.mu.Unlock()
		bc.Close()
		existing.lastSeen.Store(now)
		for _, pkt := range packetsToSend {
			_, _ = existing.backendConn.Write(pkt)
		}
		return
	}
	sh.sessions[clientAddr] = sess
	m.activeCount.Add(1)
	sh.mu.Unlock()

	for _, pkt := range packetsToSend {
		if _, err := bc.Write(pkt); err != nil {
			if *debug {
				log.Printf("[%s] First packet forward error: %v", clientAddr, err)
			}
			m.removeSession(clientAddr)
			return
		}
	}

	go m.relayBackendToClient(sess)
	if *debug {
		log.Printf("[%s] New session to %s (%s)", clientAddr, sni, backendIP)
	}
}

func (m *SessionManager) extractOrReassembleSNI(clientAddr netip.AddrPort, data []byte) (string, [][]byte, bool) {
	// Fast path: single-packet QUIC v1/v2 Initial with complete ClientHello.
	if sni, ok := extractSNI(data); ok && sni != "" {
		// Flush any previously buffered packets if present.
		m.pendingMu.Lock()
		ph := m.pending[clientAddr]
		delete(m.pending, clientAddr)
		m.pendingMu.Unlock()
		if ph != nil {
			return sni, append(ph.packets, data), true
		}
		return sni, [][]byte{data}, true
	}

	// Slow path: Post-Quantum / fragmented QUIC Initial CRYPTO frames across 2+ datagrams.
	frags, ok := decryptInitialCryptoFrames(data)
	if !ok || len(frags) == 0 {
		return "", nil, false
	}

	now := m.nowUnix.Load()
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()

	ph, exists := m.pending[clientAddr]
	if !exists {
		if len(m.pending) >= maxPendingClients {
			// Evict stale pending handshakes.
			for k, v := range m.pending {
				if now-v.created >= 3 {
					delete(m.pending, k)
				}
			}
			if len(m.pending) >= maxPendingClients {
				return "", nil, false
			}
		}
		ph = &pendingHandshake{
			crypto:  make(map[uint64][]byte, 4),
			created: now,
		}
		m.pending[clientAddr] = ph
	}
	if len(ph.packets) < maxPendingPackets {
		ph.packets = append(ph.packets, data)
	}
	for _, f := range frags {
		if ph.total+len(f.data) <= maxPendingCrypto {
			ph.crypto[f.offset] = f.data
			ph.total += len(f.data)
		}
	}

	// Reassemble contiguous bytes starting at offset 0.
	assembled := reassembleCrypto(ph.crypto)
	if len(assembled) > 0 {
		if sni, ok := extractSNIFromClientHello(assembled); ok && sni != "" {
			pkts := ph.packets
			delete(m.pending, clientAddr)
			return sni, pkts, true
		}
	}
	return "", nil, false
}

func reassembleCrypto(chunks map[uint64][]byte) []byte {
	var out []byte
	var offset uint64
	for {
		part, ok := chunks[offset]
		if !ok || len(part) == 0 {
			break
		}
		out = append(out, part...)
		offset += uint64(len(part))
		if len(out) > maxPendingCrypto {
			break
		}
	}
	return out
}

func selectBackendIPv4(ips []net.IP) (net.IP, bool) {
	for _, ip := range ips {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4, true
		}
	}
	return nil, false
}

func (m *SessionManager) relayBackendToClient(sess *Session) {
	bufPtr := m.bufPool.Get().(*[]byte)
	buf := *bufPtr
	defer m.bufPool.Put(bufPtr)

	for {
		n, err := sess.backendConn.Read(buf)
		if err != nil {
			if *debug {
				log.Printf("[%s] Backend read error: %v", sess.clientAddr, err)
			}
			m.removeSession(sess.clientAddr)
			return
		}
		sess.lastSeen.Store(m.nowUnix.Load())
		if _, err := m.listener.WriteToUDPAddrPort(buf[:n], sess.clientAddr); err != nil {
			if *debug {
				log.Printf("[%s] WriteToUDP error: %v", sess.clientAddr, err)
			}
			m.removeSession(sess.clientAddr)
			return
		}
	}
}

func (m *SessionManager) removeSession(ap netip.AddrPort) {
	sh := &m.shards[shardIndex(ap)]
	sh.mu.Lock()
	sess, ok := sh.sessions[ap]
	if ok {
		delete(sh.sessions, ap)
		m.activeCount.Add(-1)
	}
	sh.mu.Unlock()
	if ok && sess.backendConn != nil {
		sess.backendConn.Close()
	}
}

func (m *SessionManager) clockAndGCLoop() {
	clockTick := time.NewTicker(1 * time.Second)
	defer clockTick.Stop()
	var ticks uint64
	timeoutSec := int64(idleTimeout.Seconds())
	if timeoutSec < 10 {
		timeoutSec = 10
	}
	for t := range clockTick.C {
		now := t.Unix()
		m.nowUnix.Store(now)
		ticks++
		if ticks%15 == 0 {
			// Sweep expired pending handshakes.
			m.pendingMu.Lock()
			for k, v := range m.pending {
				if now-v.created >= 3 {
					delete(m.pending, k)
				}
			}
			m.pendingMu.Unlock()
		}
		if ticks%30 == 0 {
			for i := range m.shards {
				sh := &m.shards[i]
				var stale []*Session
				sh.mu.Lock()
				for k, s := range sh.sessions {
					if now-s.lastSeen.Load() > timeoutSec {
						delete(sh.sessions, k)
						m.activeCount.Add(-1)
						stale = append(stale, s)
					}
				}
				sh.mu.Unlock()
				for _, s := range stale {
					if s.backendConn != nil {
						s.backendConn.Close()
					}
					if *debug {
						log.Printf("[%s] GC idle session", s.clientAddr)
					}
				}
			}
		}
	}
}

type cryptoFragment struct {
	offset uint64
	data   []byte
}

// decryptInitialCryptoFrames decrypts a QUIC v1 or v2 Initial packet and returns
// its CRYPTO frames without mutating the input slice.
func decryptInitialCryptoFrames(data []byte) ([]cryptoFragment, bool) {
	if len(data) < 5 || data[0]&0x80 == 0 {
		return nil, false
	}
	version := binary.BigEndian.Uint32(data[1:5])
	pktType := (data[0] & 0x30) >> 4

	var salt []byte
	var keyLabel, ivLabel, hpLabel string
	switch version {
	case quicVersion1:
		if pktType != initialPacketTypeV1 {
			return nil, false
		}
		salt = []byte(initialSaltV1)
		keyLabel, ivLabel, hpLabel = "quic key", "quic iv", "quic hp"
	case quicVersion2:
		if pktType != initialPacketTypeV2 {
			return nil, false
		}
		salt = []byte(initialSaltV2)
		keyLabel, ivLabel, hpLabel = "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		return nil, false
	}

	off := 5
	if len(data) < off+1 {
		return nil, false
	}
	dcidLen := int(data[off])
	off++
	if len(data) < off+dcidLen {
		return nil, false
	}
	dcid := data[off : off+dcidLen]
	off += dcidLen

	if len(data) < off+1 {
		return nil, false
	}
	scidLen := int(data[off])
	off++
	if len(data) < off+scidLen {
		return nil, false
	}
	off += scidLen

	tokenLen, n := readVarint(data[off:])
	if n == 0 || uint64(len(data)-(off+n)) < tokenLen {
		return nil, false
	}
	off += n + int(tokenLen)

	length, n := readVarint(data[off:])
	if n == 0 || uint64(len(data)-(off+n)) < length {
		return nil, false
	}
	off += n
	protected := data[off : off+int(length)]

	// Derive initial keys
	initialSecret := hkdfExtract(salt, dcid)
	clientInitialSecret := hkdfExpandLabel(initialSecret, "client in", nil, 32)
	key := hkdfExpandLabel(clientInitialSecret, keyLabel, nil, 16)
	iv := hkdfExpandLabel(clientInitialSecret, ivLabel, nil, 12)
	hp := hkdfExpandLabel(clientInitialSecret, hpLabel, nil, 16)

	// Header protection (AES-128-ECB)
	hpCipher, err := aes.NewCipher(hp)
	if err != nil {
		return nil, false
	}
	if len(protected) < 5 {
		return nil, false
	}
	sampleOffset := 4
	if len(protected) < sampleOffset+16 {
		sampleOffset = 0
	}
	if sampleOffset+16 > len(protected) {
		return nil, false
	}
	var mask [16]byte
	hpCipher.Encrypt(mask[:], protected[sampleOffset:sampleOffset+16])

	firstByte := data[0] ^ (mask[0] & 0x1f)
	pnLen := int(firstByte&0x03) + 1
	if len(protected) < pnLen {
		return nil, false
	}
	var packetNumber [4]byte
	for i := 0; i < pnLen; i++ {
		packetNumber[i] = protected[i] ^ mask[1+i]
	}

	var nonce [12]byte
	copy(nonce[:], iv)
	for i := 0; i < pnLen; i++ {
		nonce[11-i] ^= packetNumber[pnLen-1-i]
	}

	aesBlock, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	aead, err := cipher.NewGCM(aesBlock)
	if err != nil {
		return nil, false
	}

	aad := make([]byte, off+pnLen)
	copy(aad, data[:off+pnLen])
	aad[0] = firstByte
	copy(aad[off:], packetNumber[:pnLen])

	ciphertext := protected[pnLen:]
	if len(ciphertext) < tagSize {
		return nil, false
	}
	plaintext, err := aead.Open(nil, nonce[:], ciphertext, aad)
	if err != nil {
		return nil, false
	}

	return collectCryptoFrames(plaintext), true
}

// extractSNI decrypts a QUIC v1 or v2 Initial packet and returns the SNI hostname.
func extractSNI(data []byte) (string, bool) {
	frags, ok := decryptInitialCryptoFrames(data)
	if !ok || len(frags) == 0 {
		return "", false
	}
	if len(frags) == 1 && frags[0].offset == 0 {
		return extractSNIFromClientHello(frags[0].data)
	}
	chunks := make(map[uint64][]byte, len(frags))
	for _, f := range frags {
		chunks[f.offset] = f.data
	}
	if assembled := reassembleCrypto(chunks); len(assembled) > 0 {
		if sni, ok := extractSNIFromClientHello(assembled); ok && sni != "" {
			return sni, true
		}
	}
	for _, f := range frags {
		if sni, ok := extractSNIFromClientHello(f.data); ok && sni != "" {
			return sni, true
		}
	}
	return "", false
}

func readVarint(buf []byte) (uint64, int) {
	if len(buf) == 0 {
		return 0, 0
	}
	first := buf[0]
	prefix := first >> 6
	length := 1 << prefix
	if len(buf) < length {
		return 0, 0
	}
	var val uint64
	switch length {
	case 1:
		val = uint64(first & 0x3f)
	case 2:
		val = uint64(first&0x3f)<<8 | uint64(buf[1])
	case 4:
		val = uint64(first&0x3f)<<24 | uint64(buf[1])<<16 | uint64(buf[2])<<8 | uint64(buf[3])
	case 8:
		val = binary.BigEndian.Uint64(buf)
		val &= 0x3fffffffffffffff
	}
	return val, length
}

func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpand(prk []byte, info []byte, length int) []byte {
	var okm []byte
	var prev []byte
	n := (length + sha256.Size - 1) / sha256.Size
	for i := 1; i <= n; i++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{byte(i)})
		prev = mac.Sum(nil)
		okm = append(okm, prev...)
	}
	return okm[:length]
}

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	qlabel := "tls13 " + label
	lbl := make([]byte, 0, 2+1+len(qlabel)+1+len(context))
	lbl = append(lbl, byte(length>>8), byte(length))
	lbl = append(lbl, byte(len(qlabel)))
	lbl = append(lbl, qlabel...)
	lbl = append(lbl, byte(len(context)))
	lbl = append(lbl, context...)
	return hkdfExpand(secret, lbl, length)
}

func collectCryptoFrames(plaintext []byte) []cryptoFragment {
	var out []cryptoFragment
	off := 0
	for off < len(plaintext) {
		frameType := plaintext[off]
		off++
		switch frameType {
		case 0x00: // PADDING
			for off < len(plaintext) && plaintext[off] == 0x00 {
				off++
			}
		case 0x01: // PING (no payload)
			continue
		case 0x06: // CRYPTO
			cryptoOff, n := readVarint(plaintext[off:])
			if n == 0 {
				return out
			}
			off += n
			dataLen, n := readVarint(plaintext[off:])
			if n == 0 || uint64(len(plaintext)-off-n) < dataLen {
				return out
			}
			off += n
			chunk := make([]byte, dataLen)
			copy(chunk, plaintext[off:off+int(dataLen)])
			out = append(out, cryptoFragment{offset: cryptoOff, data: chunk})
			off += int(dataLen)
		case 0x02, 0x03: // ACK / ACK_ECN
			_, n := readVarint(plaintext[off:])
			if n == 0 {
				return out
			}
			off += n
			_, n = readVarint(plaintext[off:])
			if n == 0 {
				return out
			}
			off += n
			ackRangeCount, n := readVarint(plaintext[off:])
			if n == 0 {
				return out
			}
			off += n
			_, n = readVarint(plaintext[off:])
			if n == 0 {
				return out
			}
			off += n
			for i := uint64(0); i < ackRangeCount; i++ {
				_, n = readVarint(plaintext[off:])
				if n == 0 {
					return out
				}
				off += n
				_, n = readVarint(plaintext[off:])
				if n == 0 {
					return out
				}
				off += n
			}
			if frameType == 0x03 {
				for i := 0; i < 3; i++ {
					_, n = readVarint(plaintext[off:])
					if n == 0 {
						return out
					}
					off += n
				}
			}
		default:
			if frameType&0x08 != 0 { // STREAM frame
				_, n := readVarint(plaintext[off:])
				if n == 0 {
					return out
				}
				off += n
				if frameType&0x04 != 0 {
					_, n = readVarint(plaintext[off:])
					if n == 0 {
						return out
					}
					off += n
				}
				var dataLen uint64
				if frameType&0x02 != 0 {
					dataLen, n = readVarint(plaintext[off:])
					if n == 0 {
						return out
					}
					off += n
				} else {
					dataLen = uint64(len(plaintext) - off)
				}
				if uint64(len(plaintext)-off) < dataLen {
					return out
				}
				off += int(dataLen)
			} else {
				return out
			}
		}
	}
	return out
}

// extractSNIFromClientHello parses a TLS ClientHello from either a TLS record
// or QUIC CRYPTO frame handshake bytes.
func extractSNIFromClientHello(data []byte) (string, bool) {
	if len(data) < 5 {
		return "", false
	}
	var hs []byte
	if data[0] == 0x16 {
		recordLen := binary.BigEndian.Uint16(data[3:5])
		if len(data) < 5+int(recordLen) {
			return "", false
		}
		hs = data[5 : 5+int(recordLen)]
	} else if data[0] == 0x01 {
		hs = data
	} else {
		return "", false
	}
	if len(hs) < 4 || hs[0] != 0x01 {
		return "", false
	}
	hello := hs[4:]
	if len(hello) < 34 {
		return "", false
	}
	off := 34
	if len(hello) < off+1 {
		return "", false
	}
	sessionIDLen := int(hello[off])
	off++
	if len(hello) < off+sessionIDLen+2 {
		return "", false
	}
	off += sessionIDLen
	csLen := binary.BigEndian.Uint16(hello[off : off+2])
	off += 2
	if len(hello) < off+int(csLen)+1 {
		return "", false
	}
	off += int(csLen)
	cmLen := int(hello[off])
	off++
	if len(hello) < off+cmLen+2 {
		return "", false
	}
	off += cmLen
	extLen := binary.BigEndian.Uint16(hello[off : off+2])
	off += 2
	// Even if trailing extensions (like PQ key_share) are in a second packet,
	// we can still scan whichever complete extensions are present!
	extLimit := off + int(extLen)
	if extLimit > len(hello) {
		extLimit = len(hello)
	}
	extensions := hello[off:extLimit]
	eo := 0
	for eo+4 <= len(extensions) {
		extType := binary.BigEndian.Uint16(extensions[eo : eo+2])
		extDataLen := binary.BigEndian.Uint16(extensions[eo+2 : eo+4])
		if eo+4+int(extDataLen) > len(extensions) {
			return "", false
		}
		extData := extensions[eo+4 : eo+4+int(extDataLen)]
		if extType == 0x0000 {
			if len(extData) < 2 {
				return "", false
			}
			sniListLen := binary.BigEndian.Uint16(extData[0:2])
			if int(sniListLen) > len(extData)-2 {
				return "", false
			}
			sniData := extData[2 : 2+sniListLen]
			if len(sniData) < 3 || sniData[0] != 0x00 {
				return "", false
			}
			sniLen := binary.BigEndian.Uint16(sniData[1:3])
			if int(sniLen) > len(sniData)-3 {
				return "", false
			}
			return string(sniData[3 : 3+sniLen]), true
		}
		eo += 4 + int(extDataLen)
	}
	return "", false
}

func parseAllowPrefixes(raw string) []netip.Prefix {
	var out []netip.Prefix
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func parseSelfIPSet(raw string) map[netip.Addr]struct{} {
	out := map[netip.Addr]struct{}{}
	for _, base := range []string{"127.0.0.1", "::1", "0.0.0.0", "::"} {
		if a, err := netip.ParseAddr(base); err == nil {
			out[a] = struct{}{}
		}
	}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if a, err := netip.ParseAddr(part); err == nil {
			out[a.Unmap()] = struct{}{}
		}
	}
	return out
}

func notifyReady() error {
	sock := os.Getenv("NOTIFY_SOCKET")
	if sock == "" {
		return nil
	}
	if strings.HasPrefix(sock, "@") {
		sock = "\x00" + sock[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte("READY=1"))
	return err
}

func main() {
	flag.Parse()
	if *debug {
		log.SetFlags(log.LstdFlags | log.Lshortfile)
	}

	addr, err := net.ResolveUDPAddr("udp", *listenAddr)
	if err != nil {
		log.Fatalf("ResolveUDPAddr error: %v", err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		log.Fatalf("ListenUDP error: %v", err)
	}
	defer conn.Close()

	// Size kernel UDP socket buffers for bursty QUIC downloads (best-effort).
	_ = conn.SetReadBuffer(4 << 20)
	_ = conn.SetWriteBuffer(4 << 20)

	cidrRaw := *allowCIDR
	if cidrRaw == "" {
		cidrRaw = os.Getenv("QUIC_ALLOW_CIDR")
	}
	resRaw := *resolverAddr
	if resRaw == "" {
		resRaw = os.Getenv("QUIC_RESOLVER")
	}
	selfRaw := *selfIPsFlag
	if selfRaw == "" {
		selfRaw = os.Getenv("QUIC_SELF_IPS")
	}

	allow := parseAllowPrefixes(cidrRaw)
	selfIPs := parseSelfIPSet(selfRaw)
	dns := newDNSResolver(resRaw, selfIPs, *dnsTTL)
	mgr := newSessionManager(conn, dns, allow, *maxSessions)

	if err := notifyReady(); err != nil && *debug {
		log.Printf("sd_notify warning: %v", err)
	}
	log.Printf("QUIC SNI Proxy listening on UDP %s (v1+v2, acl=%d, resolver=%s)",
		*listenAddr, len(allow), resRaw)

	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if !os.IsTimeout(err) {
				log.Printf("ReadFromUDP error: %v", err)
			}
			continue
		}
		if !mgr.isAllowed(clientAddr) {
			continue
		}
		// Zero-allocation hot path: lookup by value netip.AddrPort in sharded map,
		// update coarse atomic timestamp, forward directly without goroutine spawn.
		if sess := mgr.getSession(clientAddr); sess != nil {
			sess.lastSeen.Store(mgr.nowUnix.Load())
			if _, err := sess.backendConn.Write(buf[:n]); err != nil && *debug {
				log.Printf("[%s] Write to backend error: %v", clientAddr, err)
			}
			continue
		}
		// Bounded setup worker pool (prevents goroutine bomb under UDP flood).
		data := make([]byte, n)
		copy(data, buf[:n])
		select {
		case mgr.setupCh <- setupJob{clientAddr: clientAddr, data: data}:
		default:
			if *debug {
				log.Printf("[%s] setup queue full, drop", clientAddr)
			}
		}
	}
}
