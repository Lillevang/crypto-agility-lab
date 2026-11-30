// frontend is a minimal HTTPS service that calls the backend over TLS on every
// request and reports what was negotiated on that hop, so service-to-service
// cryptography is observable from outside the cluster.
//
// Like the backend it reads its certificate, key and trust anchor once at
// startup: replacing any of them requires a restart.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"crypto-agility-lab/internal/tlsinfo"
)

type backendResult struct {
	OK     bool          `json:"ok"`
	Status int           `json:"status,omitempty"`
	Error  string        `json:"error,omitempty"`
	TLS    *tlsinfo.Info `json:"tls,omitempty"`
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func backendClient(caFile string) (*http.Client, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificates found in %s", caFile)
	}
	return &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool},
			// One handshake per request, so every probe observes the
			// backend hop afresh. Not a production setting.
			DisableKeepAlives: true,
		},
	}, nil
}

func callBackend(client *http.Client, url string) backendResult {
	resp, err := client.Get(url)
	if err != nil {
		return backendResult{Error: err.Error()}
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	res := backendResult{OK: resp.StatusCode == http.StatusOK, Status: resp.StatusCode}
	if resp.TLS != nil {
		info := tlsinfo.Describe(*resp.TLS)
		res.TLS = &info
	}
	return res
}

func main() {
	addr := env("LISTEN_ADDR", ":8443")
	certFile := env("TLS_CERT_FILE", "/tls/tls.crt")
	keyFile := env("TLS_KEY_FILE", "/tls/tls.key")
	backendURL := env("BACKEND_URL", "https://backend.crypto-lab.svc.cluster.local:8443/")
	caFile := env("BACKEND_CA_FILE", "/trust/ca.crt")

	client, err := backendClient(caFile)
	if err != nil {
		log.Fatalf("loading backend trust anchor: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		res := callBackend(client, backendURL)
		w.Header().Set("Content-Type", "application/json")
		if !res.OK {
			w.WriteHeader(http.StatusBadGateway)
		}
		json.NewEncoder(w).Encode(map[string]any{"service": "frontend", "backend": res})
	})

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("frontend listening on %s, backend %s", addr, backendURL)
	log.Fatal(srv.ListenAndServeTLS(certFile, keyFile))
}
