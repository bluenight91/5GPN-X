// wa-shim.go - High-performance TCP/443 WhatsApp no-SNI + Direct TLS SNI gateway.
// Pure Go stdlib. Replaces the single-threaded Python asyncio wa-shim in the
// hot TCP/443 path with multi-core Go + Linux splice(2) zero-copy forwarding.
//
// Behaviour (100% compatible with wa-shim.env):
//   - ED/WA Noise prefixes from WA_SHIM_ALLOW_CIDR -> g.whatsapp.net:443 (with
//     multi-IP failover and fail-open to WA_SHIM_BACKEND).
//   - TLS ClientHello (0x16 0x03) when WA_SHIM_DIRECT_SNI=1 (default) and source
//     is in WA_SHIM_ALLOW_CIDR -> extract SNI in-process, resolve IPv4 via an
//     in-memory singleflight TTL DNS cache (rejecting self/private IPs), dial
//     upstream directly as pxout, and splice(2) zero-copy! Eliminates the
//     loopback TCP hop + userspace double-copy through sniproxy.
//   - Everything else (fragmented ClientHello, non-TLS, direct dial failure, or
//     WA_SHIM_DIRECT_SNI=0) -> fail-open transparently to WA_SHIM_BACKEND
//     (127.0.0.1:8443 sniproxy) using splice(2) zero-copy.
//
// Build: go build -ldflags="-s -w" -o wa-shim wa-shim.go
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxClientHelloPeek = 16384
	halfCloseDrainWait = 30 * time.Second
)

type config struct {
	listenAddr     string
	backendAddr    string
	waHost         string
	waPort         int
	resolvers      []string
	selfIPs        map[netip.Addr]struct{}
	allowCIDRs     []netip.Prefix
	peekTimeout    time.Duration
	connectTimeout time.Duration
	dnsTTL         time.Duration
	maxConn        int64
	directSNI      bool
}

type dnsCacheEntry struct {
	ips     []netip.Addr
	expires int64 // unix seconds
}

type dnsFlight struct {
	done chan struct{}
	ips  []netip.Addr
}

type dnsCache struct {
	resolvers []string
	selfIPs   map[netip.Addr]struct{}
	minTTL    time.Duration
	maxTTL    time.Duration

	mu      sync.RWMutex
	entries map[string]dnsCacheEntry

	flightMu sync.Mutex
	flights  map[string]*dnsFlight
}

func newDNSCache(resolvers []string, selfIPs map[netip.Addr]struct{}, defaultTTL time.Duration) *dnsCache {
	if defaultTTL < 10*time.Second {
		defaultTTL = 10 * time.Second
	}
	return &dnsCache{
		resolvers: resolvers,
		selfIPs:   selfIPs,
		minTTL:    defaultTTL,
		maxTTL:    300 * time.Second,
		entries:   make(map[string]dnsCacheEntry, 1024),
		flights:   make(map[string]*dnsFlight),
	}
}

func (c *dnsCache) isBlockedIP(addr netip.Addr) bool {
	if !addr.Is4() {
		return true
	}
	if _, ok := c.selfIPs[addr]; ok {
		return true
	}
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified()
}

func (c *dnsCache) resolve(ctx context.Context, host string) []netip.Addr {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if c.isBlockedIP(addr) {
			return nil
		}
		return []netip.Addr{addr}
	}

	now := time.Now().Unix()
	c.mu.RLock()
	if ent, ok := c.entries[host]; ok && now < ent.expires {
		ips := ent.ips
		c.mu.RUnlock()
		return ips
	}
	c.mu.RUnlock()

	// Singleflight dedupe concurrent lookups for the same hostname.
	c.flightMu.Lock()
	if fl, ok := c.flights[host]; ok {
		c.flightMu.Unlock()
		select {
		case <-fl.done:
			return fl.ips
		case <-ctx.Done():
			return nil
		}
	}
	fl := &dnsFlight{done: make(chan struct{})}
	c.flights[host] = fl
	c.flightMu.Unlock()

	ips, ttl := c.queryResolvers(ctx, host)
	if len(ips) > 0 {
		if ttl < c.minTTL {
			ttl = c.minTTL
		}
		if ttl > c.maxTTL {
			ttl = c.maxTTL
		}
		c.mu.Lock()
		if len(c.entries) > 16384 {
			// Bound memory on low-RAM hosts by evicting expired/stale entries.
			for k, v := range c.entries {
				if now >= v.expires || len(c.entries) > 12288 {
					delete(c.entries, k)
				}
			}
		}
		c.entries[host] = dnsCacheEntry{
			ips:     ips,
			expires: time.Now().Add(ttl).Unix(),
		}
		c.mu.Unlock()
	}

	fl.ips = ips
	close(fl.done)
	c.flightMu.Lock()
	delete(c.flights, host)
	c.flightMu.Unlock()
	return ips
}

func (c *dnsCache) queryResolvers(ctx context.Context, host string) ([]netip.Addr, time.Duration) {
	for _, r := range c.resolvers {
		addr := ensurePort(r, "53")
		res := &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				return d.DialContext(dctx, "udp", addr)
			},
		}
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		rawIPs, err := res.LookupNetIP(qctx, "ip4", host)
		cancel()
		if err != nil || len(rawIPs) == 0 {
			continue
		}
		clean := make([]netip.Addr, 0, len(rawIPs))
		for _, ip := range rawIPs {
			ip = ip.Unmap()
			if !c.isBlockedIP(ip) {
				clean = append(clean, ip)
			}
		}
		if len(clean) > 0 {
			return clean, c.minTTL
		}
	}
	return nil, 0
}

type gateway struct {
	cfg    config
	dns    *dnsCache
	dialer *net.Dialer
	active atomic.Int64
	bufs   sync.Pool
}

func newGateway(cfg config) *gateway {
	return &gateway{
		cfg: cfg,
		dns: newDNSCache(cfg.resolvers, cfg.selfIPs, cfg.dnsTTL),
		dialer: &net.Dialer{
			Timeout:   cfg.connectTimeout,
			KeepAlive: 30 * time.Second,
		},
		bufs: sync.Pool{
			New: func() any {
				b := make([]byte, maxClientHelloPeek)
				return &b
			},
		},
	}
}

func (g *gateway) sourceAllowed(addr net.Addr) bool {
	ta, ok := addr.(*net.TCPAddr)
	if !ok || ta.IP == nil {
		return false
	}
	ip, ok := netip.AddrFromSlice(ta.IP)
	if !ok {
		return false
	}
	ip = ip.Unmap()
	for _, p := range g.cfg.allowCIDRs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// classifyPrefix detects WhatsApp Noise handshakes ("ED" or "WA").
func classifyPrefix(data []byte) bool {
	return len(data) >= 2 && ((data[0] == 'E' && data[1] == 'D') || (data[0] == 'W' && data[1] == 'A'))
}

// extractTLSSNI parses a TLS ClientHello record and returns (sni, complete, ok).
// complete=false means more bytes are needed for the full TLS record.
func extractTLSSNI(data []byte) (string, bool, bool) {
	if len(data) < 5 {
		return "", false, false
	}
	// TLS Handshake record (0x16), major version 0x03 (SSL 3.0 / TLS 1.0-1.3).
	if data[0] != 0x16 || data[1] != 0x03 {
		return "", true, false
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	if recLen < 4 || recLen > maxClientHelloPeek-5 {
		return "", true, false
	}
	if len(data) < 5+recLen {
		return "", false, false
	}
	hs := data[5 : 5+recLen]
	if hs[0] != 0x01 { // ClientHello
		return "", true, false
	}
	if len(hs) < 4 {
		return "", true, false
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+hsLen {
		// Handshake spans multiple TLS records; fail open to sniproxy.
		return "", true, false
	}
	hello := hs[4 : 4+hsLen]
	if len(hello) < 34 {
		return "", true, false
	}
	off := 34 // client_version(2) + random(32)
	if off+1 > len(hello) {
		return "", true, false
	}
	sidLen := int(hello[off])
	off += 1 + sidLen
	if off+2 > len(hello) {
		return "", true, false
	}
	csLen := int(binary.BigEndian.Uint16(hello[off : off+2]))
	off += 2 + csLen
	if off+1 > len(hello) {
		return "", true, false
	}
	cmLen := int(hello[off])
	off += 1 + cmLen
	if off+2 > len(hello) {
		return "", true, false
	}
	extLen := int(binary.BigEndian.Uint16(hello[off : off+2]))
	off += 2
	if off+extLen > len(hello) {
		return "", true, false
	}
	exts := hello[off : off+extLen]
	for eo := 0; eo+4 <= len(exts); {
		extType := binary.BigEndian.Uint16(exts[eo : eo+2])
		eLen := int(binary.BigEndian.Uint16(exts[eo+2 : eo+4]))
		eo += 4
		if eo+eLen > len(exts) {
			return "", true, false
		}
		if extType == 0x0000 { // server_name
			extData := exts[eo : eo+eLen]
			if len(extData) < 2 {
				return "", true, false
			}
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			if 2+listLen > len(extData) {
				return "", true, false
			}
			pos := 2
			end := 2 + listLen
			for pos+3 <= end {
				nameType := extData[pos]
				nameLen := int(binary.BigEndian.Uint16(extData[pos+1 : pos+3]))
				pos += 3
				if pos+nameLen > end {
					return "", true, false
				}
				if nameType == 0x00 && nameLen > 0 {
					sni := string(extData[pos : pos+nameLen])
					if isValidHostname(sni) {
						return sni, true, true
					}
					return "", true, false
				}
				pos += nameLen
			}
			return "", true, false
		}
		eo += eLen
	}
	return "", true, false
}

func isValidHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return strings.ContainsRune(s, '.')
}

func (g *gateway) peekInitial(client net.Conn, buf []byte) int {
	deadline := time.Now().Add(g.cfg.peekTimeout)
	_ = client.SetReadDeadline(deadline)
	defer func() { _ = client.SetReadDeadline(time.Time{}) }()

	n := 0
	for n < len(buf) {
		k, err := client.Read(buf[n:])
		if k > 0 {
			n += k
			if classifyPrefix(buf[:n]) {
				// Need at most 4 bytes for ED/WA classification.
				if n >= 4 {
					break
				}
				continue
			}
			if g.cfg.directSNI && n >= 5 && buf[0] == 0x16 && buf[1] == 0x03 {
				recLen := int(binary.BigEndian.Uint16(buf[3:5]))
				if recLen < 4 || recLen > len(buf)-5 || n >= 5+recLen {
					break
				}
				continue
			}
			if n >= 2 {
				break
			}
		}
		if err != nil {
			break
		}
	}
	return n
}

func tuneTCP(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
		_ = tc.SetNoDelay(true)
	}
}

// relaySplice replays the already-peeked initial bytes and then invokes
// io.Copy directly between net.TCPConn endpoints so Go's stdlib TCPConn.ReadFrom
// engages Linux splice(2) kernel-to-kernel zero-copy transfer.
func relaySplice(client, upstream net.Conn, initial []byte) {
	if len(initial) > 0 {
		if _, err := upstream.Write(initial); err != nil {
			return
		}
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, client)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	// Allow half-closed peer to finish flushing within bounded drain window.
	timer := time.NewTimer(halfCloseDrainWait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		_ = client.SetDeadline(time.Now())
		_ = upstream.SetDeadline(time.Now())
		<-done
	}
}

func (g *gateway) dialAndRelay(ctx context.Context, client net.Conn, target string, initial []byte) bool {
	upstream, err := g.dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		return false
	}
	tuneTCP(upstream)
	defer upstream.Close()
	relaySplice(client, upstream, initial)
	return true
}

func (g *gateway) handle(client net.Conn) {
	defer client.Close()
	if g.active.Add(1) > g.cfg.maxConn {
		g.active.Add(-1)
		return
	}
	defer g.active.Add(-1)
	tuneTCP(client)

	bufPtr := g.bufs.Get().(*[]byte)
	buf := *bufPtr
	n := g.peekInitial(client, buf)
	// Copy only the peeked slice before returning the 16KB buffer to the pool
	// so long-lived idle connections don't pin 16KB each in RAM!
	var initial []byte
	if n > 0 {
		initial = make([]byte, n)
		copy(initial, buf[:n])
	}
	g.bufs.Put(bufPtr)

	allowed := g.sourceAllowed(client.RemoteAddr())
	ctx := context.Background()

	// 1. WhatsApp no-SNI Noise fast-path (ED/WA from allowed client CIDRs).
	if allowed && classifyPrefix(initial) {
		ips := g.dns.resolve(ctx, g.cfg.waHost)
		for _, ip := range ips {
			target := net.JoinHostPort(ip.String(), strconv.Itoa(g.cfg.waPort))
			if g.dialAndRelay(ctx, client, target, initial) {
				return
			}
		}
		if len(ips) > 0 {
			log.Printf("wa-shim: WhatsApp edge unavailable; failing open to backend for %v", client.RemoteAddr())
		}
	}

	// 2. Direct TLS SNI fast-path (zero-copy splice straight to upstream:443,
	// bypassing the loopback hop + userspace double-copy through sniproxy).
	if allowed && g.cfg.directSNI && len(initial) >= 5 && initial[0] == 0x16 && initial[1] == 0x03 {
		if sni, _, ok := extractTLSSNI(initial); ok {
			ips := g.dns.resolve(ctx, sni)
			for _, ip := range ips {
				target := net.JoinHostPort(ip.String(), "443")
				if g.dialAndRelay(ctx, client, target, initial) {
					return
				}
			}
		}
	}

	// 3. Fail-open to local sniproxy backend (zero-copy splice).
	_ = g.dialAndRelay(ctx, client, g.cfg.backendAddr, initial)
}

func envStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func envFloatDur(key string, defSec float64) time.Duration {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			return time.Duration(f * float64(time.Second))
		}
	}
	return time.Duration(defSec * float64(time.Second))
}

func envBool(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return def
	}
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

func ensurePort(hostport, defPort string) string {
	hostport = strings.TrimSpace(hostport)
	if _, _, err := net.SplitHostPort(hostport); err == nil {
		return hostport
	}
	return net.JoinHostPort(strings.Trim(hostport, "[]"), defPort)
}

func loadConfig() config {
	listenHost := envStr("WA_SHIM_LISTEN", "0.0.0.0")
	listenPort := envStr("WA_SHIM_PORT", "443")
	backend := ensurePort(envStr("WA_SHIM_BACKEND", "127.0.0.1:8443"), "8443")
	waHost := envStr("WA_SHIM_WA_HOST", "g.whatsapp.net")
	waPort := envInt("WA_SHIM_WA_PORT", 443)

	var resolvers []string
	for _, r := range strings.Split(envStr("WA_SHIM_RESOLVER", "127.0.0.1,8.8.8.8"), ",") {
		if r = strings.TrimSpace(r); r != "" {
			resolvers = append(resolvers, r)
		}
	}

	selfIPs := make(map[netip.Addr]struct{})
	for _, base := range []string{"127.0.0.1", "::1", "0.0.0.0", "::"} {
		if a, err := netip.ParseAddr(base); err == nil {
			selfIPs[a] = struct{}{}
		}
	}
	for _, item := range strings.Split(os.Getenv("WA_SHIM_SELF_IPS"), ",") {
		if item = strings.TrimSpace(item); item != "" {
			if a, err := netip.ParseAddr(item); err == nil {
				selfIPs[a.Unmap()] = struct{}{}
			}
		}
	}

	var allow []netip.Prefix
	for _, item := range strings.Split(envStr("WA_SHIM_ALLOW_CIDR", "172.22.0.0/16,127.0.0.0/8"), ",") {
		if item = strings.TrimSpace(item); item != "" {
			if p, err := netip.ParsePrefix(item); err == nil {
				allow = append(allow, p)
			}
		}
	}

	return config{
		listenAddr:     net.JoinHostPort(listenHost, listenPort),
		backendAddr:    backend,
		waHost:         waHost,
		waPort:         waPort,
		resolvers:      resolvers,
		selfIPs:        selfIPs,
		allowCIDRs:     allow,
		peekTimeout:    envFloatDur("WA_SHIM_PEEK_TIMEOUT", 3),
		connectTimeout: envFloatDur("WA_SHIM_CONNECT_TIMEOUT", 8),
		dnsTTL:         envFloatDur("WA_SHIM_DNS_TTL", 60),
		maxConn:        int64(envInt("WA_SHIM_MAXCONN", 8192)),
		directSNI:      envBool("WA_SHIM_DIRECT_SNI", true),
	}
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
	log.SetFlags(log.LstdFlags)
	cfg := loadConfig()
	ln, err := net.Listen("tcp", cfg.listenAddr)
	if err != nil {
		log.Fatalf("wa-shim: listen %s: %v", cfg.listenAddr, err)
	}
	defer ln.Close()
	if err := notifyReady(); err != nil {
		log.Printf("wa-shim: sd_notify warning: %v", err)
	}
	log.Printf("wa-shim listening %s backend=%s direct_sni=%v allow=%d",
		cfg.listenAddr, cfg.backendAddr, cfg.directSNI, len(cfg.allowCIDRs))

	gw := newGateway(cfg)
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		go gw.handle(c)
	}
}

// Keep fmt imported if needed for future diagnostics.
var _ = fmt.Sprintf
