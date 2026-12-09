// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import "testing"

// These pin the next false negatives the executable oracle found (reach
// v0.59.1, oracle-v0.1.3): code a test ran, through a path the call graph did
// not hold.

const goDecPkg = `package lib

type Dec struct{ i int }

func One() Dec { return Dec{i: 1} }

// Quo is the flaw.
func (d Dec) Quo(o Dec) Dec { return Dec{i: d.i / o.i} }

// MaxDec is set by the package's init, which every program importing the
// package runs before main.
var MaxDec Dec

func init() {
	MaxDec = One().Quo(One())
}

// Format calls nothing that reaches Quo.
func Format(s string) string { return s }
`

const goVarinitPkg = `package lib

type Dec struct{ i int }

func (d Dec) Quo(o Dec) Dec { return Dec{i: d.i / o.i} }

// half is a package variable initializer: it runs before main too.
var half = Dec{i: 2}.Quo(Dec{i: 1})

func Format(s string) string { return s }
`

// A dependency's package initializers (`func init()` and the initializers of
// its package variables) run in every program that uses the package. The
// oracle found cosmossdk.io/math GO-2024-3279 unreachable in 11 tests that
// called only math.FormatDec and friends, while the package's init ran
// LegacyDec.Quo.
func TestGoSourceDependencyPackageInitRuns(t *testing.T) {
	const target = goLibModule + ".(Dec).Quo"
	app := `package main

import "example.com/lib"

func main() {
	_ = lib.Format("1.0")
}
`
	t.Run("init function", func(t *testing.T) {
		reachedOrUndecided(t, goSourceVerdict(t, map[string]string{"dec.go": goDecPkg}, map[string]string{"main.go": app}, target))
	})
	t.Run("package variable initializer", func(t *testing.T) {
		reachedOrUndecided(t, goSourceVerdict(t, map[string]string{"dec.go": goVarinitPkg}, map[string]string{"main.go": app}, target))
	})
	t.Run("package not used: still unreachable", func(t *testing.T) {
		other := map[string]string{
			"dec.go":         goDecPkg,
			"other/other.go": "package other\n\nfunc Hello() string { return \"hi\" }\n",
		}
		app := `package main

import "example.com/lib/other"

func main() {
	_ = other.Hello()
}
`
		v := goSourceVerdict(t, other, map[string]string{"main.go": app}, target)
		if v.Verdict != Unreachable {
			t.Fatalf("verdict %s (%s), want unreachable: nothing uses the package whose init calls Quo", v.Verdict, v.Reason)
		}
	})
}

// A function or method handed as a value to a call the graph does not know
// (an interface method, a function of another package) runs when that code
// calls it. The oracle found gnark GO-2023-2333 unreachable: rangecheck's
// `api.Compiler().Defer(cht.commit)` gave commitChecker.commit no caller.
func TestGoSourceFunctionValueArgument(t *testing.T) {
	lib := `package lib

type Compiler interface {
	Defer(func(int) error)
}

type checker struct{ n int }

// commit is the flaw; it is only ever handed to Defer as a method value.
func (c *checker) commit(api int) error {
	c.n += api
	return nil
}

// flush is handed to Defer as a function value.
func flush(api int) error { return nil }

// New binds c first from a type assertion, in an inner scope, as gnark's
// newCommitRangechecker does.
func New(api Compiler, stored any) {
	if stored != nil {
		if c, ok := stored.(*checker); ok {
			_ = c
			return
		}
	}
	c := &checker{}
	api.Defer(c.commit)
	api.Defer(flush)
}

func Unused(api Compiler) {}
`
	t.Run("method value", func(t *testing.T) {
		app := `package main

import "example.com/lib"

func main() {
	lib.New(nil, nil)
}
`
		reachedOrUndecided(t, goSourceVerdict(t, map[string]string{"lib.go": lib}, map[string]string{"main.go": app}, goLibModule+".(*checker).commit"))
	})
	t.Run("function value", func(t *testing.T) {
		app := `package main

import "example.com/lib"

func main() {
	lib.New(nil, nil)
}
`
		reachedOrUndecided(t, goSourceVerdict(t, map[string]string{"lib.go": lib}, map[string]string{"main.go": app}, goLibModule+".flush"))
	})
	t.Run("registrar not called: still unreachable", func(t *testing.T) {
		app := `package main

import "example.com/lib"

func main() {
	lib.Unused(nil)
}
`
		v := goSourceVerdict(t, map[string]string{"lib.go": lib}, map[string]string{"main.go": app}, goLibModule+".(*checker).commit")
		if v.Verdict != Unreachable {
			t.Fatalf("verdict %s (%s), want unreachable: New, which hands commit over, is never called", v.Verdict, v.Reason)
		}
	})
}

// A local bound from a package variable, or from a function whose results
// are named, has that variable's or result's type, and a method called on it
// is that type's. The oracle found fulcio GO-2026-4311 unreachable:
// `config := DefaultConfig; config.prepare()` (DefaultConfig declared
// `= &FulcioConfig{...}`) and `config, err := parseConfig(b)` (results
// `(cfg *FulcioConfig, err error)`) left prepare untyped, and the chain to
// GetIssuer broke.
func TestGoSourcePackageVariableAndNamedResultReceivers(t *testing.T) {
	const target = goLibModule + ".(*Config).GetIssuer"
	lib := map[string]string{
		"config.go": `package lib

type Config struct{ issuers map[string]string }

func (c *Config) GetIssuer(u string) (string, bool) {
	s, ok := c.issuers[u]
	return s, ok
}

func (c *Config) prepare() error {
	_, _ = c.GetIssuer("k8s")
	return nil
}

var DefaultConfig = &Config{issuers: map[string]string{}}

func Load() (*Config, error) {
	config := DefaultConfig
	if err := config.prepare(); err != nil {
		return nil, err
	}
	return config, nil
}

func parseConfig(b []byte) (cfg *Config, err error) {
	cfg = &Config{}
	if len(b) == 0 {
		return nil, nil
	}
	return cfg, nil
}

func Read(b []byte) (*Config, error) {
	config, err := parseConfig(b)
	if err != nil {
		return nil, err
	}
	if err := config.prepare(); err != nil {
		return nil, err
	}
	return config, nil
}

func Direct() error { return fallback.prepare() }
`,
		"vars.go": `package lib

var fallback = &Config{}
`,
	}
	for name, call := range map[string]string{
		"local from package variable":      "lib.Load()",
		"local from named result":          "lib.Read(nil)",
		"package variable of another file": "lib.Direct()",
	} {
		t.Run(name, func(t *testing.T) {
			app := "package main\n\nimport \"example.com/lib\"\n\nfunc main() {\n\t_, _ = " + call + "\n}\n"
			if call == "lib.Direct()" {
				app = "package main\n\nimport \"example.com/lib\"\n\nfunc main() {\n\t_ = " + call + "\n}\n"
			}
			reachedOrUndecided(t, goSourceVerdict(t, lib, map[string]string{"main.go": app}, target))
		})
	}
}
