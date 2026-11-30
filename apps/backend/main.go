// backend is a minimal HTTPS service. It terminates TLS itself using a
// certificate and key read once at startup: replacing them requires a restart.
// That is deliberate; it is the naive baseline later experiments improve on.
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"time"
)

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := env("LISTEN_ADDR", ":8443")
	certFile := env("TLS_CERT_FILE", "/tls/tls.crt")
	keyFile := env("TLS_KEY_FILE", "/tls/tls.key")
	hostname, _ := os.Hostname()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"service":  "backend",
			"hostname": hostname,
			"time":     time.Now().UTC(),
		})
	})

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("backend listening on %s (cert %s)", addr, certFile)
	log.Fatal(srv.ListenAndServeTLS(certFile, keyFile))
}
