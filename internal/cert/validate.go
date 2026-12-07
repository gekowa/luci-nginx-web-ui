package cert

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

const maxChainBytes = 1 << 20
const maxKeyBytes = 64 << 10

var (
	errChain = errors.New("invalid TLS certificate chain")
	errKey   = errors.New("invalid or mismatched TLS private key")
	errNames = errors.New("invalid or uncovered TLS domain name")
	label    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// Whitespace-only lines are harmless, but never strip indentation from a
// delimiter: these exact bytes will be given to OpenSSL, not re-encoded.
func skipBlankLines(data []byte) []byte {
	for len(data) != 0 {
		line, tail, _ := bytes.Cut(data, []byte{'\n'})
		if len(bytes.Trim(line, " \t\r")) != 0 {
			break
		}
		data = tail
	}
	return data
}

// pem.Decode normally searches forward through arbitrary or malformed text. Only
// complete blocks, separated by whitespace, may become persistent material.
func block(data []byte) (*pem.Block, []byte) {
	data = skipBlankLines(data)
	b, rest := pem.Decode(data)
	if b == nil || len(b.Headers) != 0 {
		return nil, nil
	}
	used := data[:len(data)-len(rest)]
	if !bytes.HasPrefix(used, []byte("-----BEGIN "+b.Type+"-----")) || bytes.Count(used, []byte("-----BEGIN ")) != 1 {
		return nil, nil
	}
	return b, skipBlankLines(rest)
}

func parseChain(data []byte) ([]*x509.Certificate, error) {
	if len(data) == 0 || len(data) > maxChainBytes {
		return nil, errChain
	}
	var chain []*x509.Certificate
	for len(data) != 0 {
		b, rest := block(data)
		if b == nil || b.Type != "CERTIFICATE" || len(chain) >= 32 {
			return nil, errChain
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, errChain
		}
		chain = append(chain, c)
		data = rest
	}
	return chain, nil
}

func domain(name string) (string, bool) {
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 {
		return "", false
	}
	labels := strings.Split(strings.TrimPrefix(name, "*."), ".")
	for _, s := range labels {
		if !label.MatchString(s) {
			return "", false
		}
	}
	return name, strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

func validateChain(chain []*x509.Certificate, names []string, now time.Time, allowPrivateAnchor bool) error {
	leaf := chain[0]
	if now.IsZero() || leaf.IsCA || len(leaf.DNSNames) == 0 {
		return errChain
	}
	usage := x509.KeyUsageDigitalSignature
	if leaf.PublicKeyAlgorithm == x509.RSA {
		usage |= x509.KeyUsageKeyEncipherment
	}
	if leaf.KeyUsage != 0 && leaf.KeyUsage&usage == 0 {
		return errChain
	}
	for _, san := range leaf.DNSNames {
		if _, ok := domain(san); !ok {
			return errNames
		}
	}
	for _, requested := range names {
		n, ok := domain(requested)
		if !ok || leaf.VerifyHostname(n) != nil {
			return errNames
		}
	}
	seen := make(map[string]bool, len(chain))
	opts := x509.VerifyOptions{CurrentTime: now, Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for i, c := range chain {
		if seen[string(c.Raw)] {
			return errChain
		}
		seen[string(c.Raw)] = true
		if i > 0 {
			child := chain[i-1]
			if !c.IsCA || !bytes.Equal(child.RawIssuer, c.RawSubject) || child.CheckSignatureFrom(c) != nil {
				return errChain
			}
			opts.Intermediates.AddCert(c)
		}
	}
	last := chain[len(chain)-1]
	selfIssued := bytes.Equal(last.RawIssuer, last.RawSubject)
	// Treating the last supplied CA as the anchor would otherwise hide a
	// cycle: its own issuer must not be another member of this same path.
	for _, earlier := range chain[:len(chain)-1] {
		if bytes.Equal(last.RawIssuer, earlier.RawSubject) &&
			earlier.CheckSignature(last.SignatureAlgorithm, last.RawTBSCertificate, last.Signature) == nil {
			return errChain
		}
	}
	// Production issuance must chain to the system roots, never to an anchor
	// supplied by the issuer. Imports and staging may explicitly supply a CA
	// or a self-signed leaf. Equal DNs alone do not prove a self-signature:
	// a rollover with the same DN needs its actual signer in the trust store.
	if allowPrivateAnchor && ((!selfIssued && len(chain) > 1) ||
		(selfIssued && last.CheckSignature(last.SignatureAlgorithm, last.RawTBSCertificate, last.Signature) == nil)) {
		opts.Roots = x509.NewCertPool()
		opts.Roots.AddCert(last)
	}
	paths, err := leaf.Verify(opts)
	if err != nil {
		return errChain
	}
	n := len(chain)
	for _, path := range paths {
		if len(path) < n || len(path) > n+1 || !slices.EqualFunc(chain[:n-1], path[:n-1], (*x509.Certificate).Equal) {
			continue
		}
		if last.Equal(path[n-1]) {
			return nil
		}
		if opts.Roots == nil && len(path) == n && selfIssued && verifiesAnchorCopy(chain, path[n-1], opts) {
			return nil
		}
	}
	return errChain
}

// The system verifier may select an installed reissuance of the uploaded
// self-signed CA. Its authority is the same name and key, not its serial.
// A verified system path is required first; also verify the exact uploaded
// path so its terminal certificate cannot bypass its own validity/constraints.
func verifiesAnchorCopy(chain []*x509.Certificate, trusted *x509.Certificate, opts x509.VerifyOptions) bool {
	last := chain[len(chain)-1]
	key, ok := last.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !last.IsCA || !bytes.Equal(last.RawSubject, trusted.RawSubject) || !ok || !key.Equal(trusted.PublicKey) ||
		last.CheckSignature(last.SignatureAlgorithm, last.RawTBSCertificate, last.Signature) != nil {
		return false
	}
	opts.Roots = x509.NewCertPool()
	opts.Roots.AddCert(last)
	paths, err := chain[0].Verify(opts)
	if err != nil {
		return false
	}
	for _, path := range paths {
		if slices.EqualFunc(chain, path, (*x509.Certificate).Equal) {
			return true
		}
	}
	return false
}

// X509KeyPair tries each DER decoder regardless of the PEM label. The
// second field after the SEQUENCE starts distinguishes the three formats:
// PKCS#8 AlgorithmIdentifier, PKCS#1 modulus, or SEC1 privateKey. Check the
// envelope, then let TLS fully decode the key once instead of reparsing it.
func matchesKeyEnvelope(b *pem.Block) bool {
	var header struct {
		Version int
		Next    asn1.RawValue
	}
	rest, err := asn1.Unmarshal(b.Bytes, &header)
	if err != nil || len(rest) != 0 || header.Next.Class != asn1.ClassUniversal {
		return false
	}
	switch b.Type {
	case "PRIVATE KEY":
		return header.Next.Tag == asn1.TagSequence
	case "RSA PRIVATE KEY":
		return header.Next.Tag == asn1.TagInteger
	case "EC PRIVATE KEY":
		return header.Next.Tag == asn1.TagOctetString
	}
	return false
}

func (r *Repository) validateMaterial(source Source, chain, key []byte, names []string, now time.Time) error {
	certs, err := parseChain(chain)
	if err != nil {
		return err
	}
	if err := validateChain(certs, names, now, source == Imported || r.env == Staging); err != nil {
		return err
	}
	if len(key) == 0 || len(key) > maxKeyBytes {
		return errKey
	}
	b, rest := block(key)
	if b == nil || len(rest) != 0 || !matchesKeyEnvelope(b) {
		return errKey
	}
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return errKey
	}
	// Go 1.21 checks only RSA N. OpenWrt must not accept another E for N.
	if k, ok := pair.PrivateKey.(*rsa.PrivateKey); ok && !k.PublicKey.Equal(certs[0].PublicKey) {
		return errKey
	}
	return nil
}
