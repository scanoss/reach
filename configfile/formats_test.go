// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"strings"
	"testing"
)

func check(t *testing.T, got []Entry, want string) {
	t.Helper()
	if g := show(got); g != want {
		t.Fatalf("got\n%s\nwant\n%s", g, want)
	}
}

func TestNginxNestedBlocks(t *testing.T) {
	src := `# tls
http {
    ssl_protocols TLSv1.2 TLSv1.3;
    server {
        listen 443 ssl;
        ssl_ciphers "ECDHE-RSA-AES128-GCM-SHA256:HIGH:!aNULL";   # comment
        ssl_conf_command Groups X25519MLKEM768:X25519;
    }
    server { ssl_ecdh_curve prime256v1; }
    include /etc/nginx/conf.d/*.conf;
}
`
	got := Parse(FormatNginx, "nginx.conf", []byte(src))
	check(t, got, `nginx.conf:3:19 http/ssl_protocols=TLSv1.2 TLSv1.3
nginx.conf:5:16 http/server/listen=443 ssl
nginx.conf:6:22 http/server/ssl_ciphers=ECDHE-RSA-AES128-GCM-SHA256:HIGH:!aNULL
nginx.conf:7:26 http/server/ssl_conf_command=Groups X25519MLKEM768:X25519
nginx.conf:9:29 http/server/ssl_ecdh_curve=prime256v1
nginx.conf:10:13 http/include=/etc/nginx/conf.d/*.conf
`)
	for _, e := range got {
		if !strings.HasPrefix(src[e.Offset:], strings.Fields(e.Value)[0]) {
			t.Errorf("offset %d of %v points at %q", e.Offset, e.Path, src[e.Offset:e.Offset+10])
		}
	}
}

func TestApacheSections(t *testing.T) {
	got := Parse(FormatApache, "ssl.conf", []byte(`SSLProtocol all -SSLv3
<VirtualHost *:443>
  SSLCipherSuite HIGH:!aNULL
  <IfModule mod_ssl.c>
    SSLOpenSSLConfCmd Curves X25519:prime256v1
  </IfModule>
</VirtualHost>
SSLHonorCipherOrder \
  on
`))
	check(t, got, `ssl.conf:1:13 SSLProtocol=all -SSLv3
ssl.conf:3:18 VirtualHost/SSLCipherSuite=HIGH:!aNULL
ssl.conf:5:23 VirtualHost/IfModule/SSLOpenSSLConfCmd=Curves X25519:prime256v1
ssl.conf:9:3 SSLHonorCipherOrder=on
`)
}

func TestPropertiesSyntax(t *testing.T) {
	got := Parse(FormatProperties, "java.security", []byte(propsSrc))
	check(t, got, propsWant)
	if e := got[0]; propsSrc[e.Offset:e.Offset+5] != "SSLv3" {
		t.Errorf("offset %d", e.Offset)
	}
}

const propsSrc = `# comment
! also a comment
jdk.tls.disabledAlgorithms=SSLv3, TLSv1, RC4, \
    DES, MD5withRSA
jdk.certpath.disabledAlgorithms : MD2, MD5
security.provider.1 SUN
key\ with\ spaces = caf\u00e9
`

const propsWant = `java.security:3:28 jdk.tls.disabledAlgorithms=SSLv3, TLSv1, RC4, DES, MD5withRSA
java.security:5:35 jdk.certpath.disabledAlgorithms=MD2, MD5
java.security:6:21 security.provider.1=SUN
java.security:7:21 key with spaces=café
`

func TestJSONCPaths(t *testing.T) {
	src := "{\n" +
		"  // MCP servers\n" +
		"  \"mcpServers\": {\n" +
		"    \"my.server\": {\"command\": \"npx\", \"args\": [\"-y\", \"pkg\",], \"env\": {}},\n" +
		"    /* block */ \"other\": {\"url\": \"https://h\", \"port\": 8443, \"on\": true, \"x\": null},\n" +
		"  },\n" +
		"}\n"
	got := Parse(FormatJSON, ".mcp.json", []byte(src))
	check(t, got, `.mcp.json:4:31 mcpServers/my.server/command=npx
.mcp.json:4:47 mcpServers/my.server/args/0=-y
.mcp.json:4:53 mcpServers/my.server/args/1=pkg
.mcp.json:4:68 mcpServers/my.server/env={}
.mcp.json:5:35 mcpServers/other/url=https://h
.mcp.json:5:55 mcpServers/other/port=8443
.mcp.json:5:67 mcpServers/other/on=true
.mcp.json:5:78 mcpServers/other/x=null
`)
	for _, e := range got {
		if !strings.HasPrefix(src[e.Offset:], e.Value) {
			t.Errorf("offset %d of %v points at %q", e.Offset, e.Path, src[e.Offset:e.Offset+5])
		}
	}
}

func TestBrokenJSONKeepsWhatItRead(t *testing.T) {
	check(t, Parse(FormatJSON, "x.json", []byte(`{"a": 1, "b": [2, }`)), "x.json:1:7 a=1\nx.json:1:16 b/0=2\n")
}

func TestGlobs(t *testing.T) {
	for _, c := range []struct {
		glob, rel string
		want      bool
	}{
		{"**/openssl*.cnf", "openssl.cnf", true},
		{"**/openssl*.cnf", "etc/ssl/openssl-fips.cnf", true},
		{"**/.vscode/settings.json", ".vscode/settings.json", true},
		{"**/.vscode/settings.json", "a/.vscode/settings.json", true},
		{"**/.vscode/settings.json", "settings.json", false},
		{"etc/*.conf", "etc/a/b.conf", false},
		{"**", "any/file", true},
	} {
		if got := MatchGlob(c.glob, c.rel); got != c.want {
			t.Errorf("MatchGlob(%q, %q) = %v", c.glob, c.rel, got)
		}
	}
}

func TestFormatOfDecidesWhenNoPatternMatches(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "conf/app.cfg", "Groups = X25519\n")
	write(t, dir, "conf/skip.cfg", "Groups = P-256\n")
	entries, _, err := Scan(dir, Options{
		Patterns: []Pattern{{Glob: "**/skip.cfg"}},
		FormatOf: func(rel string) string { return FormatOpenSSL },
	})
	if err != nil {
		t.Fatal(err)
	}
	check(t, entries, "conf/app.cfg:1:10 Groups=X25519\n")
}
