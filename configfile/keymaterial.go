// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	_ "crypto/md5" // registers the hash legacy self-signatures use
	"crypto/rsa"
	_ "crypto/sha1" // registers the hash legacy self-signatures use
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"time"
)

const (
	pemBegin = "-----BEGIN "
	pemEnd   = "-----END "
)

// Sections of certificate and key entries.
const (
	SectionCertificate = "certificate"
	SectionPrivateKey  = "privateKey"
	SectionPEMBlock    = "pemBlock"
)

// oidPBES2 is read only to reach the cipher inside PKCS#5's structure.
var oidPBES2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}

// parsePEM reads every PEM block of data, wherever it starts, in one pass: a
// BEGIN with no END before the next BEGIN is dropped. Entries carry raw OIDs,
// never algorithm names, and a private key never yields key material.
func parsePEM(data []byte) []Entry {
	var out []Entry
	lines := newLineIndex(data)
	block, open := 0, -1
	nb, ne := bytes.Index(data, []byte(pemBegin)), bytes.Index(data, []byte(pemEnd))
	for nb >= 0 || ne >= 0 {
		if nb >= 0 && (ne < 0 || nb < ne) {
			open = nb
			nb = indexFrom(data, nb+len(pemBegin), pemBegin)
			continue
		}
		end := len(data)
		if nl := bytes.IndexByte(data[ne:], '\n'); nl >= 0 {
			end = ne + nl + 1
		}
		if open >= 0 {
			// Blocks are disjoint, so decoding each one keeps the pass linear.
			if p, _ := pem.Decode(data[open:end]); p != nil {
				line, _ := lines.position(open)
				pos := Entry{Line: line, Offset: int64(open), Block: strconv.Itoa(block), Format: FormatPEM}
				out = append(out, describeBlock(p, pos)...)
				block++
			}
			open = -1
		}
		ne = indexFrom(data, end, pemEnd)
		if nb >= 0 && nb < end {
			nb = indexFrom(data, end, pemBegin)
		}
	}
	return out
}

func indexFrom(data []byte, from int, sep string) int {
	if from >= len(data) {
		return -1
	}
	if i := bytes.Index(data[from:], []byte(sep)); i >= 0 {
		return from + i
	}
	return -1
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
		e("signatureAlgorithmOID", c.SigAlg.Algorithm.String()),
		e("publicKeyFingerprintSHA256", sha256Hex(t.SubjectKey.Raw)),
		e("publicKeyAlgorithmOID", t.SubjectKey.Algorithm.Algorithm.String()),
	}
	if oid := parametersOID(t.SubjectKey.Algorithm); oid != "" {
		out = append(out, e("publicKeyParametersOID", oid))
	}
	out = append(out, e("subjectPublicKeyInfo", hex.EncodeToString(t.SubjectKey.Raw)))
	if s := selfSigned(der); s != "" {
		out = append(out, e("selfSigned", s))
	}
	if ca := basicConstraintsCA(der); ca != "" {
		out = append(out, e("basicConstraintsCA", ca))
	}
	return out
}

// basicConstraintsCA is the cA flag of the basicConstraints extension: "true",
// "false", or "" when the certificate has none or Go cannot parse it.
func basicConstraintsCA(der []byte) string {
	c, err := x509.ParseCertificate(der)
	if err != nil || !c.BasicConstraintsValid {
		return ""
	}
	if c.IsCA {
		return "true"
	}
	return "false"
}

// parametersOID returns an AlgorithmIdentifier's parameters when they are a
// single OID (a named curve, for one), else "".
func parametersOID(a pkix.AlgorithmIdentifier) string {
	var oid asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(a.Parameters.FullBytes, &oid); err != nil || len(rest) > 0 {
		return ""
	}
	return oid.String()
}

// selfSigned says whether the certificate's signature verifies with its own
// public key: "true", "false", or "" when Go cannot tell.
func selfSigned(der []byte) string {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return ""
	}
	err = c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature)
	var insecure x509.InsecureAlgorithmError
	if errors.As(err, &insecure) {
		err = checkLegacySignature(c)
	}
	switch {
	case err == nil:
		return "true"
	case errors.Is(err, x509.ErrUnsupportedAlgorithm):
		return ""
	}
	return "false"
}

// checkLegacySignature verifies the SHA-1 and MD5 signatures CheckSignature
// refuses: old self-signed certificates still use them.
func checkLegacySignature(c *x509.Certificate) error {
	var h crypto.Hash
	switch c.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		h = crypto.SHA1
	case x509.MD5WithRSA:
		h = crypto.MD5
	default:
		return x509.ErrUnsupportedAlgorithm
	}
	d := h.New()
	d.Write(c.RawTBSCertificate)
	sum := d.Sum(nil)
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if c.SignatureAlgorithm != x509.ECDSAWithSHA1 {
			return rsa.VerifyPKCS1v15(pub, h, sum, c.Signature)
		}
	case *ecdsa.PublicKey:
		if c.SignatureAlgorithm == x509.ECDSAWithSHA1 && ecdsa.VerifyASN1(pub, sum, c.Signature) {
			return nil
		}
	}
	return errors.New("signature does not verify")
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

// privateKeyEntries describes a private key by its structure: PEM type, OIDs,
// encryption, and the public half. Key material is never read into an entry.
func privateKeyEntries(p *pem.Block, pos Entry) []Entry {
	e := func(key, value string) Entry { return at(pos, SectionPrivateKey, key, value) }
	out := append([]Entry{e("pemType", p.Type)}, privateKeyAttributes(p, e)...)
	if pub := publicKeyInfoOf(p); pub != nil {
		out = append(out, e("publicKeyFingerprintSHA256", sha256Hex(pub)), e("subjectPublicKeyInfo", hex.EncodeToString(pub)))
	}
	return out
}

// publicKeyInfoOf returns the public half of an unencrypted private key,
// encoded as a certificate encodes it, so a key and its certificate share the
// fingerprint. Nothing derived from the secret leaves.
func publicKeyInfoOf(p *pem.Block) []byte {
	if p.Headers["Proc-Type"] != "" {
		return nil
	}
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
		return nil
	}
	if err != nil {
		return nil
	}
	k, ok := key.(interface{ Public() crypto.PublicKey })
	if !ok {
		return nil
	}
	der, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		return nil
	}
	return der
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func privateKeyAttributes(p *pem.Block, e func(key, value string) Entry) []Entry {
	if p.Type == "ENCRYPTED PRIVATE KEY" {
		return encryptedPKCS8(p.Bytes, e)
	}
	if p.Headers["Proc-Type"] == "4,ENCRYPTED" {
		out := []Entry{e("encrypted", "true")}
		if cipher, _, _ := strings.Cut(p.Headers["DEK-Info"], ","); cipher != "" {
			out = append(out, e("dekInfoCipher", cipher))
		}
		return out
	}
	switch p.Type {
	case "EC PRIVATE KEY":
		var k struct {
			Version    int
			PrivateKey []byte
			Curve      asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
		}
		if _, err := asn1.Unmarshal(p.Bytes, &k); err == nil && len(k.Curve) > 0 {
			return []Entry{e("parametersOID", k.Curve.String())}
		}
		return nil
	case "PRIVATE KEY":
		// The algorithm identifier is read even when Go cannot parse the key.
		var k struct {
			Version   int
			Algorithm pkix.AlgorithmIdentifier
			Key       []byte
		}
		if _, err := asn1.Unmarshal(p.Bytes, &k); err != nil {
			return []Entry{e("error", "not a PKCS#8 private key")}
		}
		out := []Entry{e("algorithmOID", k.Algorithm.Algorithm.String())}
		if oid := parametersOID(k.Algorithm); oid != "" {
			out = append(out, e("parametersOID", oid))
		}
		return out
	}
	return nil
}

// encryptedPKCS8 returns the encryption scheme's OID of an encrypted PKCS#8
// key and, under PBES2, its cipher's OID.
func encryptedPKCS8(der []byte, e func(key, value string) Entry) []Entry {
	out := []Entry{e("encrypted", "true")}
	var k struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	if _, err := asn1.Unmarshal(der, &k); err != nil {
		return out
	}
	out = append(out, e("encryptionSchemeOID", k.Algorithm.Algorithm.String()))
	if !k.Algorithm.Algorithm.Equal(oidPBES2) {
		return out
	}
	var params struct {
		KDF    pkix.AlgorithmIdentifier
		Cipher pkix.AlgorithmIdentifier
	}
	if _, err := asn1.Unmarshal(k.Algorithm.Parameters.FullBytes, &params); err == nil {
		out = append(out, e("encryptionCipherOID", params.Cipher.Algorithm.String()))
	}
	return out
}
