package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"time"
)

// merge combines the observations of several collectors into one inventory.
// A certificate stays one asset; every occurrence keeps the collector and
// access level that saw it, so no level is credited with another's finding.

type mergedOccurrence struct {
	Location  string `json:"location"`
	Encoding  string `json:"encoding"`
	Collector string `json:"collector"`
	Level     string `json:"access_level"`
}

type mergedCert struct {
	certificate
	Occurrences []mergedOccurrence `json:"occurrences"`
	// From the manual reference, when a match rule identifies the certificate.
	ReferenceID string         `json:"reference_id,omitempty"`
	Dependency  map[string]any `json:"dependency,omitempty"`
	FoundBy     []string       `json:"found_by"`
}

type mergedKey struct {
	Fingerprint string             `json:"spki_sha256"`
	PublicKey   string             `json:"public_key"`
	Occurrences []mergedOccurrence `json:"occurrences"`
}

type matrixRow struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Status map[string]string `json:"status"` // collector -> discovered | missed
}

type merged struct {
	GeneratedAt  time.Time          `json:"generated_at"`
	Collectors   []collectorRun     `json:"collectors"`
	Matrix       []matrixRow        `json:"certificate_matrix"`
	Certificates []mergedCert       `json:"certificates"`
	PublicKeys   []mergedKey        `json:"public_keys"`
	PrivateKeys  []mergedOccurrence `json:"private_key_locations"`
	Tokens       map[string]int     `json:"token_algorithms"`
	Endpoints    []json.RawMessage  `json:"tls_endpoints"`
}

type collectorRun struct {
	Collector    string   `json:"collector"`
	Level        string   `json:"access_level"`
	Unique       int      `json:"unique_certificates"`
	Reference    int      `json:"reference_certificates_discovered"`
	NotInRef     int      `json:"not_in_reference"`
	Inaccessible []string `json:"inaccessible,omitempty"`
}

func matches(r refCert, c certificate, locs []string) bool {
	if !compile(r.Match.SubjectCN).MatchString(c.SubjectCN) || !compile(r.Match.IssuerCN).MatchString(c.IssuerCN) {
		return false
	}
	if r.Match.CA != nil && *r.Match.CA != c.IsCA {
		return false
	}
	if r.Match.NotSubjectCN != "" && compile(r.Match.NotSubjectCN).MatchString(c.SubjectCN) {
		return false
	}
	loc := compile(r.Match.Location)
	for _, l := range locs {
		if loc.MatchString(l) {
			return true
		}
	}
	return false
}

func merge(args []string) {
	fs := flag.NewFlagSet("merge", flag.ExitOnError)
	refPath := fs.String("reference", "", "reference inventory as JSON")
	fs.Parse(args)
	var ref struct {
		Dependencies []map[string]any `json:"dependencies"`
		Certificates []refCert        `json:"certificates"`
	}
	readJSON(*refPath, &ref)
	deps := map[string]map[string]any{}
	for _, d := range ref.Dependencies {
		deps[fmt.Sprint(d["id"])] = d
	}

	out := merged{GeneratedAt: time.Now().UTC().Truncate(time.Second), Tokens: map[string]int{}}
	certs := map[string]*mergedCert{}
	keys := map[string]*mergedKey{}
	rows := make([]matrixRow, len(ref.Certificates))
	for i, r := range ref.Certificates {
		rows[i] = matrixRow{ID: r.ID, Name: r.Name, Status: map[string]string{}}
	}

	for _, file := range fs.Args() {
		var obs observations
		readJSON(file, &obs)
		run := collectorRun{Collector: obs.Collector, Level: obs.Level, Unique: len(obs.Certificates), Inaccessible: obs.Inaccessible}
		for i := range rows {
			rows[i].Status[obs.Collector] = "missed"
		}
		for _, c := range obs.Certificates {
			m := certs[c.Fingerprint]
			if m == nil {
				m = &mergedCert{certificate: c}
				m.certificate.Occurrences = nil
				certs[c.Fingerprint] = m
			}
			var locs []string
			for _, o := range c.Occurrences {
				locs = append(locs, o.Location)
				m.Occurrences = append(m.Occurrences, mergedOccurrence{o.Location, o.Encoding, obs.Collector, obs.Level})
			}
			m.FoundBy = append(m.FoundBy, obs.Collector)
			// Matching is per collector, on that collector's own locations.
			hit := false
			for i, r := range ref.Certificates {
				if matches(r, c, locs) {
					hit = true
					rows[i].Status[obs.Collector] = "discovered"
					m.ReferenceID = r.ID
					m.Dependency = deps[r.Dependency]
				}
			}
			if !hit {
				run.NotInRef++
			}
		}
		for _, r := range rows {
			if r.Status[obs.Collector] == "discovered" {
				run.Reference++
			}
		}
		for _, k := range obs.PublicKeys {
			m := keys[k.Fingerprint]
			if m == nil {
				m = &mergedKey{Fingerprint: k.Fingerprint, PublicKey: k.PublicKey}
				keys[k.Fingerprint] = m
			}
			for _, o := range k.Occurrences {
				m.Occurrences = append(m.Occurrences, mergedOccurrence{o.Location, o.Encoding, obs.Collector, obs.Level})
			}
		}
		for _, p := range obs.PrivateKeys {
			out.PrivateKeys = append(out.PrivateKeys, mergedOccurrence{p.Location, p.Encoding, obs.Collector, obs.Level})
		}
		for _, t := range obs.Tokens {
			out.Tokens[t.Algorithm]++
		}
		out.Endpoints = append(out.Endpoints, obs.Endpoints...)
		out.Collectors = append(out.Collectors, run)
	}

	for _, c := range certs {
		out.Certificates = append(out.Certificates, *c)
	}
	sort.Slice(out.Certificates, func(i, j int) bool {
		a, b := out.Certificates[i], out.Certificates[j]
		if (a.ReferenceID == "") != (b.ReferenceID == "") {
			return a.ReferenceID != ""
		}
		if a.ReferenceID != b.ReferenceID {
			return a.ReferenceID < b.ReferenceID
		}
		return a.Fingerprint < b.Fingerprint
	})
	for _, k := range keys {
		out.PublicKeys = append(out.PublicKeys, *k)
	}
	sort.Slice(out.PublicKeys, func(i, j int) bool { return out.PublicKeys[i].Fingerprint < out.PublicKeys[j].Fingerprint })
	out.Matrix = rows
	writeJSON(out)

	// The matrix as a Markdown table, for the experiment README.
	var names []string
	for _, c := range out.Collectors {
		names = append(names, c.Collector)
	}
	fmt.Fprintf(os.Stderr, "| Certificate | %s |\n|---|%s\n", strings.Join(names, " | "), strings.Repeat("---|", len(names)))
	for _, r := range rows {
		cells := make([]string, len(names))
		for i, n := range names {
			cells[i] = map[string]string{"discovered": "yes", "missed": "-"}[r.Status[n]]
		}
		fmt.Fprintf(os.Stderr, "| %s %s | %s |\n", r.ID, r.Name, strings.Join(cells, " | "))
	}
	cells, extra := make([]string, len(names)), make([]string, len(names))
	for i, c := range out.Collectors {
		cells[i] = fmt.Sprintf("%d of %d", c.Reference, len(rows))
		extra[i] = fmt.Sprint(c.NotInRef)
	}
	fmt.Fprintf(os.Stderr, "| **Reference certificates** | %s |\n| **Not in the reference** | %s |\n", strings.Join(cells, " | "), strings.Join(extra, " | "))
	unlisted := 0
	for _, c := range out.Certificates {
		if c.ReferenceID == "" {
			unlisted++
		}
	}
	log.Printf("merged: %d unique certificates (%d in the reference, %d not), %d public keys, %d TLS endpoints",
		len(out.Certificates), len(out.Certificates)-unlisted, unlisted, len(out.PublicKeys), len(out.Endpoints))
}

// --- CycloneDX 1.6 CBOM export

type cdxProp struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxComponent struct {
	BOMRef   string    `json:"bom-ref"`
	Type     string    `json:"type"`
	Name     string    `json:"name"`
	Evidence *cdxEvid  `json:"evidence,omitempty"`
	Crypto   any       `json:"cryptoProperties"`
	Props    []cdxProp `json:"properties,omitempty"`
}

type cdxEvid struct {
	Occurrences []map[string]string `json:"occurrences"`
}

func cbom(args []string) {
	fs := flag.NewFlagSet("cbom", flag.ExitOnError)
	mergedPath := fs.String("merged", "", "merged inventory")
	fs.Parse(args)
	var in merged
	readJSON(*mergedPath, &in)

	var comps []cdxComponent
	algs := map[string]string{}
	alg := func(name, primitive string) string {
		if ref, ok := algs[name]; ok {
			return ref
		}
		ref := "alg:" + name
		algs[name] = ref
		comps = append(comps, cdxComponent{BOMRef: ref, Type: "cryptographic-asset", Name: name,
			Crypto: map[string]any{"assetType": "algorithm", "algorithmProperties": map[string]any{"primitive": primitive}}})
		return ref
	}
	occ := func(list []mergedOccurrence) *cdxEvid {
		e := &cdxEvid{}
		for _, o := range list {
			e.Occurrences = append(e.Occurrences, map[string]string{"location": o.Location,
				"additionalContext": o.Collector + " (" + o.Level + "), " + o.Encoding})
		}
		return e
	}
	for _, c := range in.Certificates {
		keyRef := "key:" + c.Fingerprint
		family, size, _ := strings.Cut(c.PublicKey, "-")
		keyProps := map[string]any{"type": "public-key", "algorithmRef": alg(family, "pke")}
		if family == "ECDSA" {
			keyProps["algorithmRef"] = alg(family, "signature")
		}
		var bits int
		if _, err := fmt.Sscan(size, &bits); err == nil {
			keyProps["size"] = bits
		}
		comps = append(comps, cdxComponent{BOMRef: keyRef, Type: "cryptographic-asset", Name: c.PublicKey + " public key of " + c.SubjectCN,
			Crypto: map[string]any{"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": keyProps}})
		comp := cdxComponent{BOMRef: "cert:" + c.Fingerprint, Type: "cryptographic-asset", Name: c.SubjectCN, Evidence: occ(c.Occurrences),
			Crypto: map[string]any{"assetType": "certificate", "certificateProperties": map[string]any{
				"subjectName": c.Subject, "issuerName": c.Issuer,
				"notValidBefore": c.NotBefore.Format(time.RFC3339), "notValidAfter": c.NotAfter.Format(time.RFC3339),
				"signatureAlgorithmRef": alg(c.SignatureAlgorithm, "signature"), "subjectPublicKeyRef": keyRef,
				"certificateFormat": "X.509"}}}
		if comp.Name == "" {
			comp.Name = c.Subject
		}
		comp.Props = append(comp.Props, cdxProp{"lab:fingerprint-sha256", c.Fingerprint})
		// Fields CycloneDX 1.6 has no place for travel as free-form properties.
		if c.ReferenceID != "" {
			comp.Props = append(comp.Props, cdxProp{"lab:reference-id", c.ReferenceID})
			for _, f := range []string{"id", "purpose", "owner", "origin", "consumers", "criticality", "migration_readiness", "replacement", "lifetime"} {
				if v, ok := c.Dependency[f]; ok {
					comp.Props = append(comp.Props, cdxProp{"lab:dependency:" + f, strings.TrimSpace(fmt.Sprint(v))})
				}
			}
		}
		comps = append(comps, comp)
	}
	for _, k := range in.PublicKeys {
		family, _, _ := strings.Cut(k.PublicKey, "-")
		comps = append(comps, cdxComponent{BOMRef: "key:" + k.Fingerprint, Type: "cryptographic-asset", Name: k.PublicKey + " public key",
			Evidence: occ(k.Occurrences), Crypto: map[string]any{"assetType": "related-crypto-material",
				"relatedCryptoMaterialProperties": map[string]any{"type": "public-key", "algorithmRef": alg(family, "signature")}}})
	}
	for i, raw := range in.Endpoints {
		var e endpoint
		json.Unmarshal(raw, &e)
		comps = append(comps, cdxComponent{BOMRef: fmt.Sprintf("tls:%d", i), Type: "cryptographic-asset", Name: e.Location,
			Crypto: map[string]any{"assetType": "protocol", "protocolProperties": map[string]any{
				"type": "tls", "version": strings.TrimPrefix(e.Version, "TLS "),
				"cipherSuites": []map[string]any{{"name": e.CipherSuite}}}},
			Props: []cdxProp{{"lab:negotiated-group", e.Group}, {"lab:supported-versions", strings.Join(e.SupportedVersions, ", ")},
				{"lab:supported-tls13-groups", strings.Join(e.SupportedGroups, ", ")},
				{"lab:supported-tls12-cipher-suites", strings.Join(e.TLS12Suites, ", ")}}})
	}
	writeJSON(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"metadata": map[string]any{"timestamp": in.GeneratedAt.Format(time.RFC3339),
			"component": map[string]any{"type": "platform", "name": "crypto-agility-lab", "bom-ref": "lab"}},
		"components": comps,
	})
}
