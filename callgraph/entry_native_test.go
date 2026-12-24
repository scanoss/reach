// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

func cParser() Parser   { return NewCParser() }
func cppParser() Parser { return NewCPPParser() }

// A C or C++ function a loader, a host program or the runtime calls by name
// or attribute is an entry point next to a main, not dead code.
func TestNativeEntryPoints(t *testing.T) {
	t.Parallel()
	const program = "int main(void) { return 0; }\n"
	cases := map[string]struct {
		source, target string
		root           string
		kind           RootKind
	}{
		"windows program":       {"int wWinMain(void *h) { sink(); return 0; }", "sink", "wWinMain", RootKindMain},
		"windows library":       {"int DllMain(void *h) { sink(); return 1; }", "sink", "DllMain", RootKindFrameworkEntry},
		"jni":                   {"int Java_com_acme_Key_sign(void *env) { sink(); return 0; }", "sink", "Java_com_acme_Key_sign", RootKindFrameworkEntry},
		"python module":         {"void *PyInit_key(void) { sink(); return 0; }", "sink", "PyInit_key", RootKindFrameworkEntry},
		"interrupt":             {"void USART1_IRQHandler(void) { sink(); }", "sink", "USART1_IRQHandler", RootKindFrameworkEntry},
		"constructor":           {"__attribute__((constructor)) static void boot(void) { sink(); }", "sink", "boot", RootKindFrameworkEntry},
		"constructor priority":  {"static void __attribute__((__constructor__(101))) boot(void) { sink(); }", "sink", "boot", RootKindFrameworkEntry},
		"constructor prototype": {"static void boot(void) __attribute__((destructor));\nstatic void boot(void) { sink(); }", "sink", "boot", RootKindFrameworkEntry},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			trace := scopeCase{ecosystem: ecosystemC, parser: cParser, target: tc.target, files: map[string]string{
				"a.c": "void sink(void) {}\n" + tc.source + "\n" + program,
			}}.trace(t)
			for _, chain := range trace.Chains {
				if chain.Steps[0].Function.Name == tc.root && chain.RootKind == tc.kind {
					return
				}
			}
			t.Fatalf("chains rooted at %v, want %s[%s]", rootNames(trace), tc.root, tc.kind)
		})
	}
}

// An ordinary function whose body mentions the word is not run at load.
func TestNativeLoadAttributeNeedsTheAttribute(t *testing.T) {
	t.Parallel()
	wantUnreachable(t, scopeCase{ecosystem: ecosystemC, parser: cParser, target: "sink", files: map[string]string{
		"a.c": "void sink(void) {}\n/* constructor */ __attribute__((noinline)) void unused(void) { sink(); }\nint main(void) { return 0; }\n",
	}}.trace(t))
}

// A library's public functions stay roots next to a program that does not
// call them: the ones a public header declares, and the ones that carry an
// export marker. Its internal functions nothing calls are dead code.
func TestNativeLibraryKeepsItsPublicFunctions(t *testing.T) {
	t.Parallel()
	const program = "int main(void) { return 0; }\n"
	public := scopeCase{ecosystem: ecosystemC, parser: cParser, target: "sink", files: map[string]string{
		"include/key.h": "void key_sign(void);\n",
		"lib.c":         "void sink(void) {}\nvoid key_sign(void) { sink(); }\n",
		"cli.c":         program,
	}}
	wantNoCallersRoot(t, public.trace(t), "key_sign")

	marked := scopeCase{ecosystem: ecosystemC, parser: cParser, target: "sink", files: map[string]string{
		"lib.c": "void sink(void) {}\nKEY_EXPORT void key_sign(void) { sink(); }\n" + program,
	}}
	wantNoCallersRoot(t, marked.trace(t), "key_sign")

	internal := scopeCase{ecosystem: ecosystemC, parser: cParser, target: "sink", files: map[string]string{
		"src/key.h": "void key_sign(void);\n",
		"lib.c":     "void sink(void) {}\nvoid key_sign(void) { sink(); }\n" + program,
	}}
	wantUnreachable(t, internal.trace(t))
}

// The program of a sample, a benchmark or a build script does not turn the
// library next to it into dead code. The product's own program does.
func TestSampleProgramsDoNotEstablishAModule(t *testing.T) {
	t.Parallel()
	const lib = "void sink(void) {}\nvoid key_sign(void) { sink(); }\n"
	for _, dir := range []string{"examples", "tools", "fuzz", "bench"} {
		trace := scopeCase{ecosystem: ecosystemC, parser: cParser, target: "sink", files: map[string]string{
			"src/lib.c": lib, dir + "/cli.c": "int main(void) { return 0; }\n",
		}}.trace(t)
		wantNoCallersRoot(t, trace, "key_sign")
	}
	wantUnreachable(t, scopeCase{ecosystem: ecosystemC, parser: cParser, target: "sink", files: map[string]string{
		"src/lib.c": lib, "src/cli.c": "int main(void) { return 0; }\n",
	}}.trace(t))

	const rustLib = "fn sink() {}\npub fn sign() { sink(); }\n"
	for _, script := range []string{"build.rs", "examples/show.rs", "benches/speed.rs"} {
		trace := scopeCase{ecosystem: ecosystemRust, parser: rustParser, target: "sink", files: map[string]string{
			"Cargo.toml": "[package]\nname = \"app\"\n", "src/lib.rs": rustLib, script: "fn main() {}\n",
		}}.trace(t)
		wantNoCallersRoot(t, trace, "sign")
	}
	wantUnreachable(t, scopeCase{ecosystem: ecosystemRust, parser: rustParser, target: "sink", files: map[string]string{
		"Cargo.toml": "[package]\nname = \"app\"\n", "src/keys.rs": rustLib, "src/main.rs": "fn main() {}\n",
	}}.trace(t))
}

// A fuzz target is a test, not a program.
func TestNativeFuzzTargetIsNoEntryPoint(t *testing.T) {
	t.Parallel()
	wantUnreachable(t, scopeCase{ecosystem: ecosystemC, parser: cParser, target: "sink", files: map[string]string{
		"a.c": "void sink(void) {}\nint LLVMFuzzerTestOneInput(const char *d, long n) { sink(); return 0; }\nint main(void) { return 0; }\n",
	}}.trace(t))
}

// Qt's class macros do not hide the members after them.
func TestCPPQtClassKeepsItsMembers(t *testing.T) {
	t.Parallel()
	graph := buildScopeGraph(t, ecosystemCPP, NewCPPParser(), map[string]string{"w.cpp": `
class W : public QObject {
    Q_OBJECT
public slots:
    void onClicked() { work(); }
signals:
    void done();
private Q_SLOTS:
    void hidden() {}
public:
    Q_INVOKABLE void invoked() {}
    void work() {}
};
class V : public QObject {
    Q_OBJECT
public:
    void plain() {}
Q_SIGNALS:
    void gone();
};
`})
	for _, name := range []string{"(W).onClicked", "(W).hidden", "(W).invoked", "(W).work", "(V).plain"} {
		if graph.Functions["app."+name] == nil {
			t.Errorf("no function %s", name)
		}
	}
	if callers := graph.Callers["app.(W).work"]; len(callers) != 1 || callers[0] != "app.(W).onClicked" {
		t.Errorf("callers of work = %v, want onClicked", callers)
	}
}
