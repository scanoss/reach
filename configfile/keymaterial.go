// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strconv"
	"strings"
	"time"
)

const pemBegin = "-----BEGIN "

// Sections of certificate and key entries.
const (
	SectionCertificate = "certificate"
	SectionPrivateKey  = "privateKey"
	SectionPEMBlock    = "pemBlock"
)

// parsePEM reads every PEM block of data, wherever it starts. A private key
// yields its algorithm, size and encryption only: never key material.
func parsePEM(data []byte) []Entry {
	var out []Entry
	text := string(data)
	block := 0
	for at := 0; ; {
		i := strings.Index(text[at:], pemBegin)
		if i < 0 {
			break
		}
		start := at + i
		p, rest := pem.Decode(data[start:])
		if p == nil {
			at = start + len(pemBegin)
			continue
		}
		pos := Entry{Line: 1 + strings.Count(text[:start], "\n"), Offset: int64(start), Block: strconv.Itoa(block), Format: FormatPEM}
		out = append(out, describeBlock(p, pos)...)
		block++
		at = len(data) - len(rest)
	}
	return out
}

// parseDERFile reads a file holding one DER certificate.
func parseDERFile(data []byte) []Entry {
	return certificateEntries(data, Entry{Block: "0", Format: FormatDER})
}

func describeBlock(p *pem.Block, pos Entry) []Entry {
	switch p.Type {
	case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
		return certificateEntries(p.Bytes, pos)
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "DSA PRIVATE KEY", "OPENSSH PRIVATE KEY":
		return privateKeyEntries(p, pos)
	}
	return []Entry{at(pos, SectionPEMBlock, "type", p.Type)}
}

func at(pos Entry, section, key, value string) Entry {
	pos.Path, pos.Value = []string{section, key}, value
	return pos
}

// rawCertificate is X.509's outer structure, read without x509.ParseCertificate
// so a certificate on an algorithm or curve Go does not know still yields its OIDs.
type rawCertificate struct {
	TBS struct {
		Raw          asn1.RawContent
		Version      int `asn1:"optional,explicit,default:0,tag:0"`
		Serial       *big.Int
		SigAlg       pkix.AlgorithmIdentifier
		Issuer       asn1.RawValue
		Validity     struct{ NotBefore, NotAfter time.Time }
		Subject      asn1.RawValue
		SubjectKey   spki
		IssuerUID    asn1.BitString `asn1:"optional,tag:1"`
		SubjectUID   asn1.BitString `asn1:"optional,tag:2"`
		ExtensionsIn asn1.RawValue  `asn1:"optional,explicit,tag:3"`
	}
	SigAlg pkix.AlgorithmIdentifier
	Sig    asn1.BitString
}

type spki struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func certificateEntries(der []byte, pos Entry) []Entry {
	var c rawCertificate
	if rest, err := asn1.Unmarshal(der, &c); err != nil || len(rest) > 0 {
		return []Entry{at(pos, SectionCertificate, "error", "not an X.509 certificate")}
	}
	t := &c.TBS
	e := func(key, value string) Entry { return at(pos, SectionCertificate, key, value) }
	out := []Entry{
		e("fingerprintSHA256", sha256Hex(der)),
		e("serialNumber", t.Serial.Text(16)),
		e("subject", dn(t.Subject.FullBytes)),
		e("issuer", dn(t.Issuer.FullBytes)),
		e("notBefore", t.Validity.NotBefore.UTC().Format(time.RFC3339)),
		e("notAfter", t.Validity.NotAfter.UTC().Format(time.RFC3339)),
		e("signatureAlgorithm", oidName(c.SigAlg.Algorithm)),
		e("signatureAlgorithmOID", c.SigAlg.Algorithm.String()),
	}
	alg, params, paramsOID := publicKeyInfo(t.SubjectKey)
	out = append(out,
		e("publicKeyFingerprintSHA256", sha256Hex(t.SubjectKey.Raw)),
		e("publicKeyAlgorithm", alg),
		e("publicKeyAlgorithmOID", t.SubjectKey.Algorithm.Algorithm.String()))
	if params != "" {
		out = append(out, e("publicKeyParameters", params))
	}
	if paramsOID != "" {
		out = append(out, e("publicKeyParametersOID", paramsOID))
	}
	return out
}

// publicKeyInfo returns a public key's algorithm name, its size or curve, and
// the curve's OID.
func publicKeyInfo(k spki) (alg, params, paramsOID string) {
	alg = oidName(k.Algorithm.Algorithm)
	switch {
	case k.Algorithm.Algorithm.Equal(oidRSA):
		var pub struct {
			N *big.Int
			E int
		}
		if _, err := asn1.Unmarshal(k.PublicKey.Bytes, &pub); err == nil && pub.N != nil {
			params = strconv.Itoa(pub.N.BitLen())
		}
	case k.Algorithm.Algorithm.Equal(oidECPublicKey):
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(k.Algorithm.Parameters.FullBytes, &curve); err == nil {
			params, paramsOID = oidName(curve), curve.String()
		}
	}
	return alg, params, paramsOID
}

func dn(raw []byte) string {
	var seq pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &seq); err != nil {
		return ""
	}
	var n pkix.Name
	n.FillFromRDNSequence(&seq)
	return n.String()
}

// privateKeyEntries describes a private key: its algorithm and size or curve,
// and how it is encrypted. Key material is never read into an entry.
func privateKeyEntries(p *pem.Block, pos Entry) []Entry {
	out := privateKeyAttributes(p, pos)
	if fp := publicKeyFingerprintOf(p); fp != "" {
		out = append(out, at(pos, SectionPrivateKey, "publicKeyFingerprintSHA256", fp))
	}
	return out
}

// publicKeyFingerprintOf hashes the public half of an unencrypted private key,
// encoded as a certificate encodes it, so a key and its certificate share the
// value. Only the public key is hashed: nothing derived from the secret leaves.
func publicKeyFingerprintOf(p *pem.Block) string {
	var key any
	var err error
	switch p.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(p.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(p.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(p.Bytes)
	default:
		return ""
	}
	if err != nil || p.Headers["Proc-Type"] != "" {
		return ""
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return ""
	}
	der, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return ""
	}
	return sha256Hex(der)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func privateKeyAttributes(p *pem.Block, pos Entry) []Entry {
	e := func(key, value string) Entry { return at(pos, SectionPrivateKey, key, value) }
	encrypted := func(cipherOID string) []Entry {
		out := []Entry{e("encrypted", "true")}
		if cipherOID != "" {
			out = append(out, e("encryptionAlgorithm", oidNameOr(cipherOID)), e("encryptionAlgorithmOID", cipherOID))
		}
		return out
	}
	switch p.Type {
	case "ENCRYPTED PRIVATE KEY":
		return encrypted(pbes2Cipher(p.Bytes))
	case "OPENSSH PRIVATE KEY":
		return []Entry{e("format", "openssh")}
	case "DSA PRIVATE KEY":
		return []Entry{e("algorithm", "DSA"), e("algorithmOID", oidDSA.String())}
	}
	if p.Headers["Proc-Type"] == "4,ENCRYPTED" {
		alg := strings.TrimSuffix(p.Type, " PRIVATE KEY")
		cipher, _, _ := strings.Cut(p.Headers["DEK-Info"], ",")
		return append([]Entry{e("algorithm", alg)}, append(encrypted(""), e("encryptionAlgorithm", cipher))...)
	}
	switch p.Type {
	case "RSA PRIVATE KEY":
		var k struct {
			Version int
			N       *big.Int
		}
		out := []Entry{e("algorithm", "RSA"), e("algorithmOID", oidRSA.String())}
		if _, err := asn1.Unmarshal(p.Bytes, &k); err == nil && k.N != nil {
			out = append(out, e("parameters", strconv.Itoa(k.N.BitLen())))
		}
		return out
	case "EC PRIVATE KEY":
		return ecKeyEntries(p.Bytes, e)
	}
	// PKCS#8: the algorithm identifier is read even when Go cannot parse the key.
	var k struct {
		Version   int
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
	}
	if _, err := asn1.Unmarshal(p.Bytes, &k); err != nil {
		return []Entry{e("error", "not a PKCS#8 private key")}
	}
	oid := k.Algorithm.Algorithm
	out := []Entry{e("algorithm", oidName(oid)), e("algorithmOID", oid.String())}
	switch {
	case oid.Equal(oidRSA):
		if key, err := x509.ParsePKCS8PrivateKey(p.Bytes); err == nil {
			if size := rsaSize(key); size != "" {
				out = append(out, e("parameters", size))
			}
		}
	case oid.Equal(oidECPublicKey):
		var curve asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(k.Algorithm.Parameters.FullBytes, &curve); err == nil {
			out = append(out, e("parameters", oidName(curve)), e("parametersOID", curve.String()))
		}
	}
	return out
}

func ecKeyEntries(der []byte, e func(key, value string) Entry) []Entry {
	var k struct {
		Version    int
		PrivateKey []byte
		Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	}
	out := []Entry{e("algorithm", "ECDSA"), e("algorithmOID", oidECPublicKey.String())}
	if _, err := asn1.Unmarshal(der, &k); err == nil && len(k.Curve) > 0 {
		out = append(out, e("parameters", oidName(k.Curve)), e("parametersOID", k.Curve.String()))
	}
	return out
}

// pbes2Cipher returns the cipher OID of an encrypted PKCS#8 key, or the
// encryption scheme's OID when it is not PBES2.
func pbes2Cipher(der []byte) string {
	var k struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	if _, err := asn1.Unmarshal(der, &k); err != nil {
		return ""
	}
	if !k.Algorithm.Algorithm.Equal(oidPBES2) {
		return k.Algorithm.Algorithm.String()
	}
	var params struct {
		KDF    pkix.AlgorithmIdentifier
		Cipher pkix.AlgorithmIdentifier
	}
	if _, err := asn1.Unmarshal(k.Algorithm.Parameters.FullBytes, &params); err != nil {
		return k.Algorithm.Algorithm.String()
	}
	return params.Cipher.Algorithm.String()
}
