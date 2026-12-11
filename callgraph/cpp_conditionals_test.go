// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"testing"
)

// A preprocessor conditional that splits a statement (cpp-httplib's
// read_headers: an #ifdef and its #else each close an if block and open an
// else) is an error to tree-sitter, and the C++ walk loses the enclosing
// namespace for the rest of the file: every later function was keyed without
// it (Server::listen for httplib::Server::listen), so the project's calls did
// not link. The file is read again with its conditionals blanked, as C is.
func TestCPPConditionalSplittingAStatementKeepsTheNamespace(t *testing.T) {
	t.Parallel()
	src := `namespace hl {
namespace detail {
inline bool read_headers(int n) {
  for (;;) {
    if (n == 2) {
      if (n > 1) { break; }
#ifdef ALLOW_LF
    } else {
      if (n == 1) { break; }
    }
#else
    } else {
      continue;
    }
#endif
    n--;
  }
  return true;
}
template <typename T>
inline bool read_chunked(T &x) { return read_headers(x); }
} // namespace detail
class Server { public: bool listen(int port); };
inline bool Server::listen(int port) { return detail::read_chunked(port); }
#ifdef _WIN32
inline int socket_close(int s) { return closesocket(s); }
#else
inline int socket_close(int s) { return close(s); }
#endif
} // namespace hl
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hl.h"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	analyses, err := NewCPPParser().ParseDirectory(dir, "hl")
	if err != nil || len(analyses) != 1 {
		t.Fatalf("parse: %v, %d analyses", err, len(analyses))
	}
	owners := map[string][]string{}
	for _, fn := range analyses[0].Functions {
		owners[fn.ID.Name] = append(owners[fn.ID.Name], fn.ID.Type)
	}
	t.Logf("functions: %v", owners)
	for name, want := range map[string]string{"read_chunked": "hl::detail", "listen": "hl::Server"} {
		got := owners[name]
		if len(got) != 1 || !containsQualifier(got[0], want) {
			t.Errorf("%s: %v, want it under %s", name, got, want)
		}
	}
	// Both branches of a conditional around whole functions are still read.
	if n := len(owners["socket_close"]); n != 2 {
		t.Errorf("socket_close read %d times, want 2 (one per branch)", n)
	}
}

func containsQualifier(s, q string) bool {
	for i := 0; i+len(q) <= len(s); i++ {
		if s[i:i+len(q)] == q {
			return true
		}
	}
	return false
}
