// Package tlsinfo turns a completed TLS handshake into a small, serialisable
// description of the cryptography that was actually negotiated.
//
// It reports observations only. It contains no cryptographic logic.
package tlsinfo

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"
)

// Cert describes the cryptographic properties of one certificate.
type Cert struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	PublicKey          string    `json:"public_key"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	NotAfter           time.Time `json:"not_after"`
}

// Info describes one TLS connection from the client's point of view.
type Info struct {
	Version          string `json:"version"`
	CipherSuite      string `json:"cipher_suite"`
	KeyExchangeGroup string `json:"key_exchange_group"`
	// Chain is the verified chain (leaf first, trust anchor last) when the
	// client verified the peer, otherwise the certificates the peer sent.
	Chain []Cert `json:"chain"`
}

// Describe summarises a connection state.
func Describe(cs tls.ConnectionState) Info {
	info := Info{
		Version:          tls.VersionName(cs.Version),
		CipherSuite:      tls.CipherSuiteName(cs.CipherSuite),
		KeyExchangeGroup: cs.CurveID.String(),
	}
	chain := cs.PeerCertificates
	if len(cs.VerifiedChains) > 0 {
		chain = cs.VerifiedChains[0]
	}
	for _, c := range chain {
		info.Chain = append(info.Chain, describeCert(c))
	}
	return info
}

func describeCert(c *x509.Certificate) Cert {
	return Cert{
		Subject:            c.Subject.String(),
		Issuer:             c.Issuer.String(),
		PublicKey:          DescribeKey(c.PublicKey),
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		NotAfter:           c.NotAfter.UTC(),
	}
}

// DescribeKey names a public key by algorithm and size, e.g. RSA-2048.
func DescribeKey(pub any) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA-" + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return fmt.Sprintf("unknown (%T)", pub)
	}
}
