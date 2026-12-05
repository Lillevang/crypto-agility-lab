package main

import (
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// scan is the network collector. Targets are "host:port" or a bare host, in
// which case every TCP port in -ports is tried. For each port that completes
// a TLS handshake it writes the certificates the server sent and what was
// negotiated, in the same stream format the other collectors use.
//
// The handshakes do not verify the server certificate: the collector records
// what an endpoint presents, it does not decide whether to trust it. No
// application data is sent. With -enumerate it makes extra handshakes that
// each offer a single protocol version, key exchange group or TLS 1.2 cipher
// suite, to separate what a server supports from what one client negotiated.
// Go's crypto/tls does not expose the signature scheme used in the handshake.

type endpoint struct {
	Location          string   `json:"location"`
	Version           string   `json:"negotiated_version"`
	CipherSuite       string   `json:"negotiated_cipher_suite"`
	Group             string   `json:"negotiated_group"`
	SupportedVersions []string `json:"supported_versions,omitempty"`
	SupportedGroups   []string `json:"supported_tls13_groups,omitempty"`
	TLS12Suites       []string `json:"supported_tls12_cipher_suites,omitempty"`
}

var timeout = 2 * time.Second

func handshake(addr string, cfg *tls.Config) (*tls.ConnectionState, error) {
	cfg.InsecureSkipVerify = true // collecting, not authenticating
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	return &cs, nil
}

func scan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	ports := fs.String("ports", "1-65535", "port range for targets given without a port")
	enumerate := fs.Bool("enumerate", false, "also probe supported versions, groups and TLS 1.2 suites")
	fs.Parse(args)
	lo, hi := 1, 65535
	if a, b, ok := strings.Cut(*ports, "-"); ok {
		lo, _ = strconv.Atoi(a)
		hi, _ = strconv.Atoi(b)
	}

	var open []string
	for _, t := range fs.Args() {
		if _, _, err := net.SplitHostPort(t); err == nil {
			open = append(open, t)
			continue
		}
		open = append(open, openPorts(t, lo, hi)...)
	}
	fmt.Printf("#SCAN %d open ports on %d targets\n", len(open), fs.NArg())

	for _, addr := range open {
		cs, err := handshake(addr, &tls.Config{})
		if err != nil {
			fmt.Printf("#OPEN %s %s\n", addr, strings.ReplaceAll(err.Error(), "\n", " "))
			continue
		}
		loc := "tls://" + addr
		fmt.Printf("#FILE %s\n", loc)
		for _, c := range cs.PeerCertificates {
			pem.Encode(os.Stdout, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		}
		ep := endpoint{Location: loc, Version: tls.VersionName(cs.Version),
			CipherSuite: tls.CipherSuiteName(cs.CipherSuite), Group: cs.CurveID.String()}
		if *enumerate {
			for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13} {
				if _, err := handshake(addr, &tls.Config{MinVersion: v, MaxVersion: v}); err == nil {
					ep.SupportedVersions = append(ep.SupportedVersions, tls.VersionName(v))
				}
			}
			for _, g := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
				tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521} {
				if _, err := handshake(addr, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{g}}); err == nil {
					ep.SupportedGroups = append(ep.SupportedGroups, g.String())
				}
			}
			for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
				if s.ID>>8 == 0x13 { // TLS 1.3 suites cannot be selected one at a time in Go
					continue
				}
				cfg := &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{s.ID}}
				if _, err := handshake(addr, cfg); err == nil {
					ep.TLS12Suites = append(ep.TLS12Suites, s.Name)
				}
			}
		}
		raw, _ := json.Marshal(ep)
		fmt.Printf("#TLS %s %s\n", loc, raw)
	}
}

// openPorts returns the addresses on host that accept a TCP connection.
func openPorts(host string, lo, hi int) []string {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		open []int
		sem  = make(chan struct{}, 512)
	)
	for p := lo; p <= hi; p++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(p)), 400*time.Millisecond)
			if err != nil {
				return
			}
			c.Close()
			mu.Lock()
			open = append(open, p)
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	sort.Ints(open)
	out := make([]string, len(open))
	for i, p := range open {
		out[i] = net.JoinHostPort(host, strconv.Itoa(p))
	}
	if len(open) == 0 {
		log.Printf("no open ports on %s in %d-%d", host, lo, hi)
	}
	return out
}
