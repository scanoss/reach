// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func selfSignedCert(t *testing.T, key any, pub any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x2a),
		Subject:      pkix.Name{CommonName: "svc.example"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// handmade builds a certificate Go cannot parse: any signature and key
// algorithm, any curve. Its signature is not valid; nothing here verifies it.
func handmade(t *testing.T, sigOID, keyOID asn1.ObjectIdentifier, curve asn1.ObjectIdentifier) []byte {
	t.Helper()
	alg := pkix.AlgorithmIdentifier{Algorithm: keyOID}
	if curve != nil {
		b, err := asn1.Marshal(curve)
		if err != nil {
			t.Fatal(err)
		}
		alg.Parameters = asn1.RawValue{FullBytes: b}
	}
	name, err := asn1.Marshal(pkix.Name{CommonName: "pq.example"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	tbs := struct {
		Version  int `asn1:"optional,explicit,default:0,tag:0"`
		Serial   *big.Int
		SigAlg   pkix.AlgorithmIdentifier
		Issuer   asn1.RawValue
		Validity struct{ NotBefore, NotAfter time.Time }
		Subject  asn1.RawValue
		Key      spki
	}{2, big.NewInt(7), pkix.AlgorithmIdentifier{Algorithm: sigOID}, asn1.RawValue{FullBytes: name},
		struct{ NotBefore, NotAfter time.Time }{time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)},
		asn1.RawValue{FullBytes: name}, spki{Algorithm: alg, PublicKey: asn1.BitString{Bytes: []byte{4, 1, 2}, BitLength: 24}}}
	tbsDER, err := asn1.Marshal(tbs)
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}{asn1.RawValue{FullBytes: tbsDER}, pkix.AlgorithmIdentifier{Algorithm: sigOID}, asn1.BitString{Bytes: []byte{1}, BitLength: 8}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pemOf(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

// fields keeps the section, key and value of entries.
func fields(entries []Entry) map[string]string {
	m := map[string]string{}
	for _, e := range entries {
		m[strings.Join(e.Path, ".")] = e.Value
	}
	return m
}

func TestCertificatesYieldOIDsNotNames(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		der  []byte
		want map[string]string
	}{
		{"rsa", selfSignedCert(t, rsaKey, &rsaKey.PublicKey), map[string]string{
			"certificate.signatureAlgorithmOID": "1.2.840.113549.1.1.11", "certificate.publicKeyAlgorithmOID": "1.2.840.113549.1.1.1",
			"certificate.publicKeyParametersOID": "", "certificate.selfSigned": "true",
			"certificate.subject": "CN=svc.example", "certificate.notAfter": "2027-01-01T00:00:00Z", "certificate.serialNumber": "2a",
		}},
		{"brainpool, unknown to Go", handmade(t, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}, asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}), map[string]string{
			"certificate.signatureAlgorithmOID": "1.2.840.10045.4.3.2", "certificate.publicKeyAlgorithmOID": "1.2.840.10045.2.1",
			"certificate.publicKeyParametersOID": "1.3.36.3.3.2.8.1.1.7", "certificate.selfSigned": "",
		}},
		{"ML-DSA-65", handmade(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, nil), map[string]string{
			"certificate.signatureAlgorithmOID": "2.16.840.1.101.3.4.3.18", "certificate.publicKeyAlgorithmOID": "2.16.840.1.101.3.4.3.18",
		}},
	}
	for _, c := range cases {
		got := fields(mustParse(t, FormatPEM, "c.pem", []byte(pemOf("CERTIFICATE", c.der))))
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("%s: %s = %q, want %q", c.name, k, got[k], v)
			}
		}
		if len(got["certificate.fingerprintSHA256"]) != 64 || got["certificate.subjectPublicKeyInfo"] == "" {
			t.Errorf("%s: fingerprint %q, public key info %q", c.name, got["certificate.fingerprintSHA256"], got["certificate.subjectPublicKeyInfo"])
		}
		for k := range got {
			if strings.HasSuffix(k, "Algorithm") || strings.HasSuffix(k, "Parameters") {
				t.Errorf("%s: name field %s = %q", c.name, k, got[k])
			}
		}
	}
}

func TestSelfSignedOnlyWhenItsOwnKeyVerifies(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	selfIssued := selfSignedCert(t, other, &key.PublicKey) // subject == issuer, another key signs
	legacyCert := legacySHA1Cert(t, legacy)
	for name, c := range map[string]struct {
		der  []byte
		want string
	}{"own key": {selfSignedCert(t, key, &key.PublicKey), "true"}, "self-issued, other key": {selfIssued, "false"}, "SHA-1": {legacyCert, "true"}} {
		got := fields(mustParse(t, FormatDER, "c.der", c.der))
		if got["certificate.subject"] != got["certificate.issuer"] || got["certificate.selfSigned"] != c.want {
			t.Errorf("%s: selfSigned = %q, want %q (subject %q, issuer %q)", name, got["certificate.selfSigned"], c.want, got["certificate.subject"], got["certificate.issuer"])
		}
	}
}

// legacySHA1Cert re-signs a certificate with SHA-1, which x509 no longer
// creates; both algorithm identifiers encode to the same length.
func legacySHA1Cert(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	var raw struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(selfSignedCert(t, key, &key.PublicKey), &raw); err != nil {
		t.Fatal(err)
	}
	sha1RSA := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}, Parameters: asn1.NullRawValue}
	tbs := bytes.Replace(raw.TBS.FullBytes, mustMarshal(t, raw.SigAlg), mustMarshal(t, sha1RSA), 1)
	sum := sha1.Sum(tbs)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA1, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return mustMarshal(t, struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, sha1RSA, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPEMBlocksAnywhereAndDERByContent(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := selfSignedCert(t, key, &key.PublicKey)
	bundle := "notes\n" + pemOf("CERTIFICATE", der) + "trailing text " + pemOf("CERTIFICATE REQUEST", []byte{1})
	got := mustParse(t, FormatPEM, "bundle.pem", []byte(bundle))
	var blocks []string
	for _, e := range got {
		if e.Path[1] == "fingerprintSHA256" || e.Path[1] == "type" {
			blocks = append(blocks, e.Path[0]+"@"+itoa(e.Line)+"#"+e.Block)
		}
	}
	if strings.Join(blocks, " ") != "certificate@2#0 pemBlock@"+itoa(2+strings.Count(pemOf("CERTIFICATE", der), "\n"))+"#1" {
		t.Errorf("blocks %v", blocks)
	}
	// DER content in a file named .crt is read by content, not by name.
	if f := fields(mustParse(t, FormatPEM, "der-as.crt", der)); f["certificate.publicKeyParametersOID"] != "1.2.840.10045.3.1.7" {
		t.Errorf("DER .crt: %v", f)
	}
}

func TestPrivateKeysWithoutKeyMaterial(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(rsaKey)
	sec1, _ := x509.MarshalECPrivateKey(ecKey)
	mlkem, _ := asn1.Marshal(struct {
		Version int
		Alg     pkix.AlgorithmIdentifier
		Key     []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}}, []byte("seed-bytes")})
	params, _ := asn1.Marshal(struct{ KDF, Cipher pkix.AlgorithmIdentifier }{
		pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}},
		pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}},
	})
	encrypted, _ := asn1.Marshal(struct {
		Alg  pkix.AlgorithmIdentifier
		Data []byte
	}{pkix.AlgorithmIdentifier{Algorithm: oidPBES2, Parameters: asn1.RawValue{FullBytes: params}}, []byte("ciphertext")})
	legacy := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "DES-EDE3-CBC,0011223344556677"}, Bytes: []byte{1, 2, 3}}))

	legacyPKCS8 := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00112233445566778899aabbccddeeff"}, Bytes: []byte{1, 2, 3}}))

	cases := []struct {
		name, pem string
		want      map[string]string
	}{
		{"PKCS#8 RSA", pemOf("PRIVATE KEY", pkcs8), map[string]string{"privateKey.pemType": "PRIVATE KEY", "privateKey.algorithmOID": "1.2.840.113549.1.1.1", "privateKey.parametersOID": ""}},
		{"SEC1 EC", pemOf("EC PRIVATE KEY", sec1), map[string]string{"privateKey.pemType": "EC PRIVATE KEY", "privateKey.parametersOID": "1.3.132.0.34"}},
		{"PKCS#8 ML-KEM, unknown to Go", pemOf("PRIVATE KEY", mlkem), map[string]string{"privateKey.algorithmOID": "2.16.840.1.101.3.4.4.2"}},
		{"PBES2", pemOf("ENCRYPTED PRIVATE KEY", encrypted), map[string]string{"privateKey.encrypted": "true", "privateKey.encryptionSchemeOID": "1.2.840.113549.1.5.13", "privateKey.encryptionCipherOID": "2.16.840.1.101.3.4.1.42"}},
		{"legacy encrypted", legacy, map[string]string{"privateKey.pemType": "RSA PRIVATE KEY", "privateKey.encrypted": "true", "privateKey.dekInfoCipher": "DES-EDE3-CBC", "privateKey.subjectPublicKeyInfo": ""}},
		{"legacy header on PKCS#8", legacyPKCS8, map[string]string{"privateKey.pemType": "PRIVATE KEY", "privateKey.encrypted": "true", "privateKey.algorithmOID": ""}},
	}
	for _, c := range cases {
		entries := mustParse(t, FormatPEM, "k.key", []byte(c.pem))
		got := fields(entries)
		for k, v := range c.want {
			if got[k] != v {
				t.Errorf("%s: %s = %q, want %q", c.name, k, got[k], v)
			}
		}
		secret := hex.EncodeToString(rsaKey.D.Bytes())[:32]
		body := strings.Join(strings.Split(strings.TrimSpace(c.pem), "\n")[1:], "")
		for _, e := range entries {
			for _, chunk := range []string{secret, body[:16], base64.StdEncoding.EncodeToString([]byte("seed-bytes"))} {
				if strings.Contains(e.Value, chunk) {
					t.Errorf("%s: key material in %s = %q", c.name, strings.Join(e.Path, "."), e.Value)
				}
			}
		}
	}
}

func TestScanFindsPEMInTextFilesButNotInSource(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := pemOf("CERTIFICATE", selfSignedCert(t, key, &key.PublicKey))
	dir := t.TempDir()
	write(t, dir, "certs/ca-bundle", cert)
	write(t, dir, "certs/chain.txt", "chain:\n"+cert)
	write(t, dir, "internal/tls_test.go", "const k = `"+cert+"`")
	// The caller leaves source out with an earlier pattern of no format.
	entries, _, err := Scan(dir, Options{Patterns: []Pattern{
		{Glob: "**/*.go", Format: ""},
		{Glob: "**", Format: FormatPEM, Sniff: "-----BEGIN "},
	}})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, e := range entries {
		files[e.File] = true
	}
	if !files["certs/ca-bundle"] || !files["certs/chain.txt"] || files["internal/tls_test.go"] {
		t.Errorf("files %v", files)
	}
}

func TestKeyAndItsCertificateShareThePublicKeyFingerprint(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	sec1, _ := x509.MarshalECPrivateKey(key)
	pkcs1 := x509.MarshalPKCS1PrivateKey(other)
	fp := func(section, typ string, der []byte) string {
		return fields(mustParse(t, FormatPEM, "x.pem", []byte(pemOf(typ, der))))[section+".publicKeyFingerprintSHA256"]
	}
	cert := fp("certificate", "CERTIFICATE", selfSignedCert(t, key, &key.PublicKey))
	if cert == "" || fp("privateKey", "PRIVATE KEY", pkcs8) != cert || fp("privateKey", "EC PRIVATE KEY", sec1) != cert {
		t.Errorf("certificate %q, PKCS#8 %q, SEC1 %q: want all equal", cert, fp("privateKey", "PRIVATE KEY", pkcs8), fp("privateKey", "EC PRIVATE KEY", sec1))
	}
	spki := func(section, typ string, der []byte) string {
		return fields(mustParse(t, FormatPEM, "x.pem", []byte(pemOf(typ, der))))[section+".subjectPublicKeyInfo"]
	}
	if c := spki("certificate", "CERTIFICATE", selfSignedCert(t, key, &key.PublicKey)); c == "" || spki("privateKey", "PRIVATE KEY", pkcs8) != c {
		t.Errorf("public key info of the key differs from its certificate's")
	}
	if o := fp("privateKey", "RSA PRIVATE KEY", pkcs1); o == "" || o == cert {
		t.Errorf("another key's fingerprint %q", o)
	}
}

func TestPEMScanIsLinear(t *testing.T) {
	data := []byte(strings.Repeat("-----BEGIN X-----\n", (4<<20)/18))
	done := make(chan []Entry, 1)
	go func() { done <- parsePEM(data) }()
	select {
	case got := <-done:
		if len(got) != 0 {
			t.Errorf("%d entries from unterminated blocks", len(got))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("4 MiB of unterminated BEGIN lines took over 5s")
	}
}

func TestBlockAfterABrokenOneKeepsItsOwnLine(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	broken := "-----BEGIN CERTIFICATE-----\n!!not base64!!\n-----END CERTIFICATE-----\n"
	unterminated := "-----BEGIN CERTIFICATE-----\nMIIB\n"
	data := broken + unterminated + pemOf("CERTIFICATE", selfSignedCert(t, key, &key.PublicKey))
	got := mustParse(t, FormatPEM, "b.pem", []byte(data))
	if len(got) == 0 {
		t.Fatal("no entries")
	}
	wantLine := 1 + strings.Count(broken+unterminated, "\n")
	for _, e := range got {
		if e.Line != wantLine || e.Offset != int64(len(broken+unterminated)) || e.Block != "0" {
			t.Fatalf("%v at line %d offset %d block %s, want line %d", e.Path, e.Line, e.Offset, e.Block, wantLine)
		}
	}
}

func TestBasicConstraintsCAIsReported(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := func(ca *bool) []byte {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		if ca != nil {
			tmpl.BasicConstraintsValid, tmpl.IsCA = true, *ca
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	yes, no := true, false
	for _, c := range []struct {
		der  []byte
		want string
	}{{cert(&yes), "true"}, {cert(&no), "false"}, {cert(nil), ""}} {
		got := ""
		for _, e := range mustParse(t, FormatDER, "c.der", c.der) {
			if e.Path[len(e.Path)-1] == "basicConstraintsCA" {
				got = e.Value
			}
		}
		if got != c.want {
			t.Errorf("basicConstraintsCA = %q, want %q", got, c.want)
		}
	}
}
