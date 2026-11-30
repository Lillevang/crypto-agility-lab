// probe repeatedly requests an HTTPS endpoint, performing a fresh TLS
// handshake each time, and records what happened as JSON lines: availability,
// failure class, handshake latency and the cryptography actually negotiated.
//
// Usage:
//
//	probe -url https://localhost:8443/ -ca .lab/pki/ca.crt -count 30 -out run.jsonl
//
// A JSON summary is printed to stdout. The exit status is 1 if any request failed.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"os/signal"
	"slices"
	"time"

	"crypto-agility-lab/internal/tlsinfo"
)

type record struct {
	Time        time.Time       `json:"ts"`
	OK          bool            `json:"ok"`
	ErrorClass  string          `json:"error_class,omitempty"`
	Error       string          `json:"error,omitempty"`
	Status      int             `json:"status,omitempty"`
	TotalMS     float64         `json:"total_ms"`
	HandshakeMS float64         `json:"handshake_ms,omitempty"`
	TLS         *tlsinfo.Info   `json:"tls,omitempty"`
	Backend     json.RawMessage `json:"backend,omitempty"`
}

type summary struct {
	URL             string             `json:"url"`
	Started         time.Time          `json:"started"`
	Finished        time.Time          `json:"finished"`
	Requests        int                `json:"requests"`
	Succeeded       int                `json:"succeeded"`
	Failed          int                `json:"failed"`
	FailuresByClass map[string]int     `json:"failures_by_class"`
	HandshakeMS     map[string]float64 `json:"handshake_ms"`
	// Negotiated counts each distinct combination seen on the probed hop.
	Negotiated map[string]int `json:"negotiated"`
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func classify(err error) string {
	var verr *tls.CertificateVerificationError
	var alert tls.AlertError
	var nerr net.Error
	var operr *net.OpError
	switch {
	case errors.As(err, &verr):
		return "tls_verify"
	case errors.As(err, &alert):
		return "tls_handshake"
	case errors.As(err, &nerr) && nerr.Timeout():
		return "timeout"
	case errors.As(err, &operr) && operr.Op == "dial":
		return "connect"
	case errors.As(err, &operr) && operr.Op == "remote error":
		return "tls_handshake"
	default:
		return "other"
	}
}

func probeOnce(client *http.Client, url string) record {
	rec := record{Time: time.Now().UTC()}
	var hsStart time.Time
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { hsStart = time.Now() },
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				rec.HandshakeMS = ms(time.Since(hsStart))
			}
		},
	}
	req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, url, nil)

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		rec.TotalMS = ms(time.Since(start))
		rec.ErrorClass, rec.Error = classify(err), err.Error()
		return rec
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	rec.TotalMS = ms(time.Since(start))
	rec.Status = resp.StatusCode
	if resp.TLS != nil {
		info := tlsinfo.Describe(*resp.TLS)
		rec.TLS = &info
	}

	// The frontend reports its own TLS hop to the backend; keep it verbatim.
	var payload struct {
		Backend json.RawMessage `json:"backend"`
	}
	if json.Unmarshal(body, &payload) == nil {
		rec.Backend = payload.Backend
	}
	if resp.StatusCode != http.StatusOK {
		rec.ErrorClass = "http_status"
		rec.Error = fmt.Sprintf("unexpected status %d", resp.StatusCode)
		return rec
	}
	rec.OK = true
	return rec
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[int(p*float64(len(sorted)-1)+0.5)]
}

func main() {
	url := flag.String("url", "https://localhost:8443/", "endpoint to probe")
	caFile := flag.String("ca", "", "PEM trust anchor(s); empty uses the system trust store")
	interval := flag.Duration("interval", time.Second, "delay between requests")
	count := flag.Int("count", 0, "number of requests; 0 runs until interrupted")
	timeout := flag.Duration("timeout", 3*time.Second, "per-request timeout")
	out := flag.String("out", "", "write one JSON record per request to this file")
	flag.Parse()

	tlsConf := &tls.Config{}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			log.Fatal(err)
		}
		tlsConf.RootCAs = x509.NewCertPool()
		if !tlsConf.RootCAs.AppendCertsFromPEM(pem) {
			log.Fatalf("no certificates found in %s", *caFile)
		}
	}
	client := &http.Client{
		Timeout:   *timeout,
		Transport: &http.Transport{TLSClientConfig: tlsConf, DisableKeepAlives: true},
	}

	var sink io.Writer = io.Discard
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		sink = f
	}
	enc := json.NewEncoder(sink)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	sum := summary{URL: *url, Started: time.Now().UTC(), FailuresByClass: map[string]int{}, Negotiated: map[string]int{}}
	var handshakes []float64
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

loop:
	for *count == 0 || sum.Requests < *count {
		rec := probeOnce(client, *url)
		enc.Encode(rec)
		sum.Requests++
		if rec.OK {
			sum.Succeeded++
		} else {
			sum.Failed++
			sum.FailuresByClass[rec.ErrorClass]++
			fmt.Fprintf(os.Stderr, "%s FAIL %s: %s\n", rec.Time.Format(time.RFC3339), rec.ErrorClass, rec.Error)
		}
		if rec.TLS != nil {
			handshakes = append(handshakes, rec.HandshakeMS)
			key := fmt.Sprintf("%s %s %s", rec.TLS.Version, rec.TLS.KeyExchangeGroup, rec.TLS.CipherSuite)
			if len(rec.TLS.Chain) > 0 {
				key += fmt.Sprintf(" leaf=%s/%s", rec.TLS.Chain[0].PublicKey, rec.TLS.Chain[0].SignatureAlgorithm)
			}
			sum.Negotiated[key]++
		}
		if *count != 0 && sum.Requests >= *count {
			break
		}
		select {
		case <-ctx.Done():
			break loop
		case <-ticker.C:
		}
	}

	sum.Finished = time.Now().UTC()
	slices.Sort(handshakes)
	if len(handshakes) > 0 {
		sum.HandshakeMS = map[string]float64{
			"p50": percentile(handshakes, 0.50),
			"p95": percentile(handshakes, 0.95),
			"max": handshakes[len(handshakes)-1],
		}
	}
	summaryEnc := json.NewEncoder(os.Stdout)
	summaryEnc.SetIndent("", "  ")
	summaryEnc.Encode(sum)
	if sum.Failed > 0 {
		os.Exit(1)
	}
}
