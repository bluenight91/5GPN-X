// client-mtproto.go - TCP ACL front for a loopback mtg (MTProto) instance.
// Private NPN clients only; pairs with host firewall allow rules.
//
// Build: go build -ldflags="-s -w" -o client-mtproto client-mtproto.go
// Run:   ./client-mtproto -l 0.0.0.0:5753 -b 127.0.0.1:15753 -a 172.22.0.0/16
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"
)

var (
	listenAddr  = flag.String("l", "0.0.0.0:5753", "public listen address")
	backendAddr = flag.String("b", "127.0.0.1:15753", "loopback mtg address")
	allowCIDR   = flag.String("a", "172.22.0.0/16", "comma-separated allowed client CIDRs")
	quiet       = flag.Bool("q", false, "quiet logging")
)

func main() {
	flag.Parse()
	nets, err := parseCIDRs(*allowCIDR)
	if err != nil {
		fmt.Fprintf(os.Stderr, "client-mtproto: bad -a: %v\n", err)
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	if err := notifyReady(); err != nil {
		_ = ln.Close()
		log.Fatalf("systemd readiness notification: %v", err)
	}
	if !*quiet {
		log.Printf("MTProto ACL front on %s → %s (ACL %s)", *listenAddr, *backendAddr, *allowCIDR)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go handle(c, nets)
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

func parseCIDRs(s string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty ACL")
	}
	return out, nil
}

func allowed(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

var mtDialer = &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}

func handle(c net.Conn, nets []*net.IPNet) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil || !allowed(net.ParseIP(host), nets) {
		return
	}
	up, err := mtDialer.Dial("tcp", *backendAddr)
	if err != nil {
		return
	}
	defer up.Close()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	if tc, ok := up.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	// Clear deadlines for long-lived Telegram sessions after connect.
	_ = c.SetDeadline(time.Time{})
	_ = up.SetDeadline(time.Time{})
	errc := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(up, c)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errc <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(c, up)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		errc <- struct{}{}
	}()
	<-errc
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case <-errc:
	case <-timer.C:
		_ = c.SetDeadline(time.Now())
		_ = up.SetDeadline(time.Now())
		<-errc
	}
}
