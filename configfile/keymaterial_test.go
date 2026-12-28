// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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
			"certificate.publicKeyParametersOID": "",
			"certificate.subject":                "CN=svc.example", "certificate.notAfter": "2027-01-01T00:00:00Z", "certificate.serialNumber": "2a",
		}},
		{"brainpool, unknown to Go", handmade(t, asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}, asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}), map[string]string{
			"certificate.signatureAlgorithmOID": "1.2.840.10045.4.3.2", "certificate.publicKeyAlgorithmOID": "1.2.840.10045.2.1",
			"certificate.publicKeyParametersOID": "1.3.36.3.3.2.8.1.1.7",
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

// reach reports structure only: whether a signature verifies is not its call.
func TestCertificatesCarryNoSignatureCheck(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	got := fields(mustParse(t, FormatDER, "c.der", selfSignedCert(t, key, &key.PublicKey)))
	if _, ok := got["certificate.selfSigned"]; ok {
		t.Errorf("certificate carries selfSigned = %q", got["certificate.selfSigned"])
	}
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
	go func() { out, _ := parsePEM(data); done <- out }()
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

// OpenSSL's TRUSTED CERTIFICATE carries trust settings after the certificate;
// the certificate still reads, and its fingerprint covers it alone.
func TestTrustedCertificateWithTrustSettings(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der := selfSignedCert(t, key, &key.PublicKey)
	aux := []byte{0x30, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01} // SEQUENCE { SEQUENCE { serverAuth } }
	got := fields(mustParse(t, FormatPEM, "t.pem", []byte(pemOf("TRUSTED CERTIFICATE", append(append([]byte{}, der...), aux...)))))
	want := fields(mustParse(t, FormatPEM, "c.pem", []byte(pemOf("CERTIFICATE", der))))
	if got["certificate.error"] != "" || got["certificate.fingerprintSHA256"] != want["certificate.fingerprintSHA256"] {
		t.Errorf("trusted %v, plain %v", got, want)
	}
	if fields(mustParse(t, FormatPEM, "c.pem", []byte(pemOf("CERTIFICATE", append(append([]byte{}, der...), aux...)))))["certificate.error"] == "" {
		t.Error("a CERTIFICATE block with trailing bytes was read")
	}
}

// A PEM bundle with more blocks than any file needs is refused.
func TestPEMTooManyEntriesIsRefused(t *testing.T) {
	body := strings.Repeat("-----BEGIN A-----\n-----END A-----\n", maxEntries+1)
	if out, err := Parse(FormatPEM, "x.pem", []byte(body)); err == nil {
		t.Errorf("read %d entries, want an error", len(out))
	}
}

// A file with no PEM block and no DER SEQUENCE holds no certificate, not a broken one.
func TestNoCertificateIsNoEntry(t *testing.T) {
	for _, src := range []string{"", "just some text\n", "-----END A-----\n"} {
		if out, err := Parse(FormatPEM, "x.pem", []byte(src)); err != nil || len(out) != 0 {
			t.Errorf("%q: %v, %v", src, out, err)
		}
	}
	if out, _ := Parse(FormatDER, "x.der", []byte{0x30, 0x03, 0x02, 0x01, 0x00}); fields(out)["certificate.error"] == "" {
		t.Errorf("a DER SEQUENCE that is no certificate: %v", out)
	}
}
