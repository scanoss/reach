// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import "testing"

// A deep specifier written with the file's extension names the same module
// as one written without it: `require('httplib/lib/parse.js')` and the ESM
// `import parse from 'httplib/lib/parse.js'` (ESM requires the extension)
// load lib/parse.js, which the library's graph keys httplib/lib/parse. Reach
// read such a call unreachable: the application keyed it
// httplib/lib/parse.js.default, which no function of the library is.
func TestNodeSourceDeepSpecifierWithExtension(t *testing.T) {
	lib := func() map[string]string {
		return map[string]string{
			"index.js":     "module.exports = require('./lib/parse');\n",
			"lib/utils.js": "exports.split = function split(s) { return s.split('&'); };\n",
			"lib/parse.js": "var utils = require('./utils');\nmodule.exports = function (s) { return utils.split(s); };\n",
		}
	}
	cases := []struct {
		name string
		app  map[string]string
		want Verdict
	}{
		{"require without the extension", map[string]string{"index.js": "const parse = require('httplib/lib/parse');\nparse('a=b');\n"}, Reachable},
		{"require with the extension", map[string]string{"index.js": "const parse = require('httplib/lib/parse.js');\nparse('a=b');\n"}, Reachable},
		{"ESM import with the extension", map[string]string{"index.mjs": "import parse from 'httplib/lib/parse.js';\nparse('a=b');\n"}, Reachable},
		{"another module with the extension", map[string]string{"index.js": "require('httplib/lib/other.js')('a=b');\n"}, Unreachable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := nodeSourceVerdict(t, lib(), tc.app, "httplib/lib/parse.exports")
			if v.Verdict != tc.want {
				t.Fatalf("verdict = %s (%s), want %s", v.Verdict, v.Reason, tc.want)
			}
		})
	}
}
