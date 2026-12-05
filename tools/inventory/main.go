// inventory normalises what the experiment 02 collectors found and compares
// it with the manual reference inventory from experiment 01.
//
// Usage:
//
//	inventory normalize -collector node-filesystem -level node < node.raw > observations.json
//	inventory compare -reference reference.json -observations observations.json > coverage.json
//	inventory scan [-enumerate] host:port|host ... > network.raw
//	inventory merge -reference reference.json observations.json ... > merged.json
//	inventory cbom -merged merged.json > cbom.json
//
// normalize reads the collector stream described in collect-node.sh. A
// certificate is one asset however many places hold it: assets are keyed by
// the SHA-256 fingerprint and every location is kept as an occurrence.
//
// compare reads the reference as JSON (the recipe converts inventory.yaml with
// yq, so this tool needs nothing outside the standard library). It writes the
// coverage as JSON to stdout and a short summary to stderr.
//
// The tool parses public material only. It never reads a private key.
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"crypto-agility-lab/internal/tlsinfo"
)

type occurrence struct {
	Location string `json:"location"`
	Encoding string `json:"encoding"` // pem | base64-embedded
}

type certificate struct {
	Fingerprint        string       `json:"fingerprint_sha256"`
	Subject            string       `json:"subject"`
	Issuer             string       `json:"issuer"`
	SubjectCN          string       `json:"subject_cn"`
	IssuerCN           string       `json:"issuer_cn"`
	PublicKey          string       `json:"public_key"`
	SignatureAlgorithm string       `json:"signature_algorithm"`
	NotBefore          time.Time    `json:"not_before"`
	NotAfter           time.Time    `json:"not_after"`
	IsCA               bool         `json:"is_ca"`
	SelfSigned         bool         `json:"self_signed"`
	Occurrences        []occurrence `json:"occurrences"`
}

type publicKey struct {
	Fingerprint string       `json:"spki_sha256"`
	PublicKey   string       `json:"public_key"`
	Occurrences []occurrence `json:"occurrences"`
}

type token struct {
	Location  string `json:"location"`
	Algorithm string `json:"alg"`
}

type observations struct {
	Collector    string        `json:"collector"`
	Level        string        `json:"access_level"`
	CollectedAt  time.Time     `json:"collected_at"`
	Certificates []certificate `json:"certificates"`
	PublicKeys   []publicKey   `json:"public_keys"`
	// Presence only: where a private key was seen. Nothing about the key.
	PrivateKeys []occurrence `json:"private_key_locations"`
	Tokens      []token      `json:"tokens"`
	// TLS endpoints a network collector completed a handshake with.
	Endpoints []json.RawMessage `json:"tls_endpoints,omitempty"`
	// Open ports that did not complete a TLS handshake.
	NonTLS []string `json:"open_non_tls,omitempty"`
	// Things the collector was refused access to. Not the same as absent.
	Inaccessible []string `json:"inaccessible,omitempty"`
}

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal("usage: inventory normalize|compare|scan|merge|cbom [flags]")
	}
	switch os.Args[1] {
	case "normalize":
		normalize(os.Args[2:])
	case "compare":
		compare(os.Args[2:])
	case "scan":
		scan(os.Args[2:])
	case "merge":
		merge(os.Args[2:])
	case "cbom":
		cbom(os.Args[2:])
	default:
		log.Fatalf("unknown command %q", os.Args[1])
	}
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func normalize(args []string) {
	fs := flag.NewFlagSet("normalize", flag.ExitOnError)
	collector := fs.String("collector", "", "collector name")
	level := fs.String("level", "", "access level: network|api|node|artefact")
	fs.Parse(args)

	certs := map[string]*certificate{}
	keys := map[string]*publicKey{}
	out := observations{Collector: *collector, Level: *level, CollectedAt: time.Now().UTC().Truncate(time.Second)}
	seenKey := map[string]bool{}

	var where occurrence
	var block strings.Builder
	flush := func() {
		rest := []byte(block.String())
		block.Reset()
		for {
			var b *pem.Block
			b, rest = pem.Decode(rest)
			if b == nil {
				return
			}
			switch b.Type {
			case "CERTIFICATE":
				c, err := x509.ParseCertificate(b.Bytes)
				if err != nil {
					log.Printf("unparseable certificate in %s: %v", where.Location, err)
					continue
				}
				fp := fingerprint(c.Raw)
				if certs[fp] == nil {
					certs[fp] = &certificate{
						Fingerprint: fp, Subject: c.Subject.String(), Issuer: c.Issuer.String(),
						SubjectCN: c.Subject.CommonName, IssuerCN: c.Issuer.CommonName,
						PublicKey: tlsinfo.DescribeKey(c.PublicKey), SignatureAlgorithm: c.SignatureAlgorithm.String(),
						NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
						IsCA: c.IsCA, SelfSigned: c.Subject.String() == c.Issuer.String(),
					}
				}
				certs[fp].Occurrences = appendOnce(certs[fp].Occurrences, where)
			case "PUBLIC KEY":
				pub, err := x509.ParsePKIXPublicKey(b.Bytes)
				if err != nil {
					log.Printf("unparseable public key in %s: %v", where.Location, err)
					continue
				}
				fp := fingerprint(b.Bytes)
				if keys[fp] == nil {
					keys[fp] = &publicKey{Fingerprint: fp, PublicKey: tlsinfo.DescribeKey(pub)}
				}
				keys[fp].Occurrences = appendOnce(keys[fp].Occurrences, where)
			}
		}
	}

	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	lines := 0
	for sc.Scan() {
		line := sc.Text()
		lines++
		kind, rest, _ := strings.Cut(line, " ")
		switch kind {
		case "#FILE", "#B64":
			flush()
			where = occurrence{Location: rest, Encoding: map[string]string{"#FILE": "pem", "#B64": "base64-embedded"}[kind]}
		case "#KEY":
			flush()
			if !seenKey[rest] {
				seenKey[rest] = true
				out.PrivateKeys = append(out.PrivateKeys, occurrence{Location: rest, Encoding: "present"})
			}
		case "#JWT":
			flush()
			loc, header, _ := strings.Cut(rest, " ")
			out.Tokens = append(out.Tokens, token{Location: loc, Algorithm: jwtAlg(header)})
		case "#JWK":
			flush()
			loc, raw, _ := strings.Cut(rest, " ")
			der, desc, err := jwkToSPKI([]byte(raw))
			if err != nil {
				log.Printf("unusable JWK at %s: %v", loc, err)
				continue
			}
			fp := fingerprint(der)
			if keys[fp] == nil {
				keys[fp] = &publicKey{Fingerprint: fp, PublicKey: desc}
			}
			keys[fp].Occurrences = appendOnce(keys[fp].Occurrences, occurrence{Location: loc, Encoding: "jwk"})
		case "#TLS":
			flush()
			_, raw, _ := strings.Cut(rest, " ")
			out.Endpoints = append(out.Endpoints, json.RawMessage(raw))
		case "#OPEN":
			flush()
			out.NonTLS = append(out.NonTLS, rest)
		case "#SCANNED", "#SCAN", "#API":
			flush()
		case "#DENIED":
			flush()
			out.Inaccessible = append(out.Inaccessible, rest)
		default:
			block.WriteString(line)
			block.WriteByte('\n')
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		log.Fatal(err)
	}
	// An empty stream means the collector did not run, not that the system
	// holds no cryptography. Refuse to write an inventory that says so.
	if lines == 0 {
		log.Fatal("collector produced no output: inaccessible, not empty")
	}

	for _, c := range certs {
		out.Certificates = append(out.Certificates, *c)
	}
	sort.Slice(out.Certificates, func(i, j int) bool {
		a, b := out.Certificates[i], out.Certificates[j]
		if a.Occurrences[0].Location != b.Occurrences[0].Location {
			return a.Occurrences[0].Location < b.Occurrences[0].Location
		}
		return a.Fingerprint < b.Fingerprint
	})
	for _, k := range keys {
		out.PublicKeys = append(out.PublicKeys, *k)
	}
	sort.Slice(out.PublicKeys, func(i, j int) bool { return out.PublicKeys[i].Fingerprint < out.PublicKeys[j].Fingerprint })
	writeJSON(out)
}

func appendOnce(list []occurrence, o occurrence) []occurrence {
	for _, e := range list {
		if e == o {
			return list
		}
	}
	return append(list, o)
}

// jwkToSPKI converts an RSA or EC public JWK to DER SubjectPublicKeyInfo, so
// a key published as a JWK gets the same fingerprint as the same key in PEM.
func jwkToSPKI(raw []byte) ([]byte, string, error) {
	var k struct {
		Kty, N, E, Crv, X, Y string
	}
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, "", err
	}
	num := func(s string) *big.Int {
		b, _ := base64.RawURLEncoding.DecodeString(s)
		return new(big.Int).SetBytes(b)
	}
	var pub any
	switch k.Kty {
	case "RSA":
		pub = &rsa.PublicKey{N: num(k.N), E: int(num(k.E).Int64())}
	case "EC":
		curve := map[string]elliptic.Curve{"P-256": elliptic.P256(), "P-384": elliptic.P384(), "P-521": elliptic.P521()}[k.Crv]
		if curve == nil {
			return nil, "", fmt.Errorf("unsupported curve %q", k.Crv)
		}
		pub = &ecdsa.PublicKey{Curve: curve, X: num(k.X), Y: num(k.Y)}
	default:
		return nil, "", fmt.Errorf("unsupported key type %q", k.Kty)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	return der, tlsinfo.DescribeKey(pub), err
}

// jwtAlg returns the alg field of a JWT header segment.
func jwtAlg(segment string) string {
	raw, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil {
		return "unknown"
	}
	var h struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(raw, &h) != nil || h.Alg == "" {
		return "unknown"
	}
	return h.Alg
}

// --- compare

type refCert struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Dependency string `json:"dependency"`
	CreatedBy  string `json:"created_by"`
	Match      struct {
		SubjectCN string `json:"subject_cn"`
		IssuerCN  string `json:"issuer_cn"`
		Location  string `json:"location"`
		CA        *bool  `json:"ca"`
		// NotSubjectCN excludes look-alikes the other rules cannot separate.
		NotSubjectCN string `json:"not_subject_cn"`
	} `json:"match"`
}

type covered struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Dependency   string   `json:"dependency"`
	Status       string   `json:"status"` // discovered | missed
	Fingerprints []string `json:"fingerprints,omitempty"`
	Occurrences  int      `json:"occurrences"`
}

type extraGroup struct {
	Directory    string `json:"directory"`
	Certificates int    `json:"certificates"`
	Example      string `json:"example_subject"`
}

type coverage struct {
	Collector string `json:"collector"`
	Level     string `json:"access_level"`
	Reference struct {
		Certificates int `json:"certificates"`
		Discovered   int `json:"discovered"`
		Missed       int `json:"missed"`
	} `json:"reference"`
	Observed struct {
		UniqueCertificates int `json:"unique_certificates"`
		Occurrences        int `json:"certificate_occurrences"`
		PublicKeys         int `json:"public_keys"`
		PrivateKeyLocs     int `json:"private_key_locations"`
		Tokens             int `json:"tokens"`
	} `json:"observed"`
	Certificates []covered `json:"certificates"`
	// Unique certificates the reference does not list, grouped by the
	// directory of their first location. To be investigated, not dismissed.
	NotInReference      int            `json:"not_in_reference"`
	NotInReferenceByDir []extraGroup   `json:"not_in_reference_by_directory"`
	TokenAlgorithms     map[string]int `json:"token_algorithms"`
}

func compare(args []string) {
	fs := flag.NewFlagSet("compare", flag.ExitOnError)
	refPath := fs.String("reference", "", "reference inventory as JSON")
	obsPath := fs.String("observations", "", "normalised observations")
	fs.Parse(args)

	var ref struct {
		Certificates []refCert `json:"certificates"`
	}
	readJSON(*refPath, &ref)
	var obs observations
	readJSON(*obsPath, &obs)
	if len(ref.Certificates) == 0 {
		log.Fatal("reference lists no certificates")
	}

	cov := coverage{Collector: obs.Collector, Level: obs.Level, TokenAlgorithms: map[string]int{}}
	matched := map[string]bool{}
	for _, r := range ref.Certificates {
		subj, iss, loc := compile(r.Match.SubjectCN), compile(r.Match.IssuerCN), compile(r.Match.Location)
		c := covered{ID: r.ID, Name: r.Name, Dependency: r.Dependency, Status: "missed"}
		for _, o := range obs.Certificates {
			if !subj.MatchString(o.SubjectCN) || !iss.MatchString(o.IssuerCN) || !anyLocation(loc, o.Occurrences) ||
				(r.Match.CA != nil && *r.Match.CA != o.IsCA) ||
				(r.Match.NotSubjectCN != "" && compile(r.Match.NotSubjectCN).MatchString(o.SubjectCN)) {
				continue
			}
			matched[o.Fingerprint] = true
			c.Status = "discovered"
			c.Fingerprints = append(c.Fingerprints, o.Fingerprint)
			c.Occurrences += len(o.Occurrences)
		}
		if c.Status == "discovered" {
			cov.Reference.Discovered++
		} else {
			cov.Reference.Missed++
		}
		cov.Certificates = append(cov.Certificates, c)
	}
	cov.Reference.Certificates = len(ref.Certificates)

	groups := map[string]*extraGroup{}
	for _, o := range obs.Certificates {
		cov.Observed.Occurrences += len(o.Occurrences)
		if matched[o.Fingerprint] {
			continue
		}
		cov.NotInReference++
		dir := path.Dir(o.Occurrences[0].Location)
		if groups[dir] == nil {
			groups[dir] = &extraGroup{Directory: dir, Example: o.Subject}
		}
		groups[dir].Certificates++
	}
	for _, g := range groups {
		cov.NotInReferenceByDir = append(cov.NotInReferenceByDir, *g)
	}
	sort.Slice(cov.NotInReferenceByDir, func(i, j int) bool {
		a, b := cov.NotInReferenceByDir[i], cov.NotInReferenceByDir[j]
		if a.Certificates != b.Certificates {
			return a.Certificates > b.Certificates
		}
		return a.Directory < b.Directory
	})
	cov.Observed.UniqueCertificates = len(obs.Certificates)
	cov.Observed.PublicKeys = len(obs.PublicKeys)
	cov.Observed.PrivateKeyLocs = len(obs.PrivateKeys)
	cov.Observed.Tokens = len(obs.Tokens)
	for _, t := range obs.Tokens {
		cov.TokenAlgorithms[t.Algorithm]++
	}
	writeJSON(cov)

	fmt.Fprintf(os.Stderr, "%s (%s): %d of %d reference certificates discovered\n",
		cov.Collector, cov.Level, cov.Reference.Discovered, cov.Reference.Certificates)
	for _, c := range cov.Certificates {
		fmt.Fprintf(os.Stderr, "  %-10s %s %-32s %d occurrence(s)\n", c.Status, c.ID, c.Name, c.Occurrences)
	}
	fmt.Fprintf(os.Stderr, "%d unique certificates at %d locations; %d are not in the reference\n",
		cov.Observed.UniqueCertificates, cov.Observed.Occurrences, cov.NotInReference)
}

func compile(expr string) *regexp.Regexp {
	re, err := regexp.Compile(expr)
	if err != nil {
		log.Fatalf("bad pattern %q in reference: %v", expr, err)
	}
	return re
}

func anyLocation(re *regexp.Regexp, occ []occurrence) bool {
	for _, o := range occ {
		if re.MatchString(o.Location) {
			return true
		}
	}
	return false
}

func readJSON(file string, v any) {
	raw, err := os.ReadFile(file)
	if err != nil {
		log.Fatal(err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		log.Fatalf("%s: %v", file, err)
	}
}

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		log.Fatal(err)
	}
}
