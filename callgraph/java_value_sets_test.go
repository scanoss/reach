// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"
	"strings"
	"testing"
)

// Invented sources in the shape of a signing library: an abstract base class
// keeps the JCA name its subclass constructor passes up through super(...),
// static factories on the base build the subclass, and the subclass reads the
// name back through the base's getter.

const javaSignerBaseSrc = `package lib.sign;
public abstract class Signer {
    private final String id;
    private final String jcaName;
    protected Signer(String id, String jcaName) {
        this.id = id;
        this.jcaName = jcaName;
    }
    public String getJcaName() { return jcaName; }
    public static Signer mac256(byte[] key) { return new MacSigner("M256", "HmacSHA256", key); }
    public static Signer mac384(byte[] key) { return new MacSigner("M384", "HmacSHA384", key); }
%s
}
`

const javaMacSignerTemplate = `package lib.sign;
%sclass MacSigner extends Signer {
    private final byte[] key;
    %sMacSigner(String id, String jca, byte[] key) {
        super(id, jca);
        this.key = key;
    }
    public byte[] sign(byte[] data) throws Exception { return Engine.mac(getJcaName(), key, data); }
}
`

const javaEngineSrc = `package lib.sign;
class Engine {
    static byte[] mac(String alg, byte[] key, byte[] data) throws Exception { return javax.crypto.Mac.getInstance(alg).doFinal(data); }
}
`

func signerFiles(baseExtra, macModifier, ctorModifier string) map[string]string {
	return map[string]string{
		"lib/sign/Signer.java":    strings.Replace(javaSignerBaseSrc, "%s", baseExtra, 1),
		"lib/sign/MacSigner.java": strings.Replace(strings.Replace(javaMacSignerTemplate, "%s", macModifier, 1), "%s", ctorModifier, 1),
		"lib/sign/Engine.java":    javaEngineSrc,
	}
}

// argumentSourceOf returns the one source node of argument index of the call
// to callee made in the function whose key contains fn.
func argumentSourceOf(t *testing.T, graph *CallGraph, fn, callee string, index int) SourceNode {
	t.Helper()
	for key, decl := range graph.Functions {
		if !strings.Contains(key, fn) {
			continue
		}
		for _, call := range decl.Calls {
			if call.Callee.Name != callee || index >= len(call.ArgumentSources) {
				continue
			}
			if sources := call.ArgumentSources[index]; len(sources) == 1 {
				return sources[0]
			}
			t.Fatalf("%s: argument %d sources = %+v, want one node", key, index, call.ArgumentSources[index])
		}
	}
	t.Fatalf("no call to %s in %s", callee, fn)
	return SourceNode{}
}

func assertValueSet(t *testing.T, node SourceNode, nodeType string, want ...string) {
	t.Helper()
	if node.Type != nodeType || len(node.SourceNodes) != 0 || !node.MayValuesExhaustive {
		t.Fatalf("source = %+v, want an exhaustive %s value set", node, nodeType)
	}
	if !slices.Equal(node.MayValues, want) {
		t.Fatalf("MayValues = %v, want %v", node.MayValues, want)
	}
}

func assertSingleValue(t *testing.T, node SourceNode, nodeType, want string) {
	t.Helper()
	switch {
	case nodeType == sourceNodeValue && node.Type == sourceNodeValue && node.Value == want && len(node.SourceNodes) == 0:
	case nodeType == sourceNodeField && node.Type == sourceNodeField && len(node.SourceNodes) == 1 &&
		node.SourceNodes[0].Type == sourceNodeValue && node.SourceNodes[0].Value == want:
	default:
		t.Fatalf("source = %+v, want %s holding %s", node, nodeType, want)
	}
	if len(node.MayValues) != 0 {
		t.Fatalf("source = %+v, want no MayValues for a single value", node)
	}
}

// A field the base class sets from its constructor, filled through a
// subclass's super(...) from every construction the code holds, reads as the
// set of those values.
func TestJavaFieldValueSet_SuperChainConstructions(t *testing.T) {
	t.Parallel()
	graph := parseInlineJavaFiles(t, signerFiles("", "", ""))
	assertValueSet(t, argumentSourceOf(t, graph, "(MacSigner).sign#", "mac#3", 0), sourceNodeExpression, `"HmacSHA256"`, `"HmacSHA384"`)
}

// One construction gives one value, in the shape a folded getter has.
func TestJavaFieldValueSet_SingleConstruction(t *testing.T) {
	t.Parallel()
	files := signerFiles("", "", "")
	files["lib/sign/Signer.java"] = strings.Replace(files["lib/sign/Signer.java"],
		`    public static Signer mac384(byte[] key) { return new MacSigner("M384", "HmacSHA384", key); }`+"\n", "", 1)
	graph := parseInlineJavaFiles(t, files)
	assertSingleValue(t, argumentSourceOf(t, graph, "(MacSigner).sign#", "mac#3", 0), sourceNodeField, `"HmacSHA256"`)
}

// A constructor delegating through this(...) and a constant passed by name
// both count.
func TestJavaFieldValueSet_ThisDelegationAndNamedConstant(t *testing.T) {
	t.Parallel()
	files := signerFiles(`    public static Signer legacy(byte[] key) { return new MacSigner(key); }
    public static Signer named(byte[] key) { return new MacSigner("N", Names.SHA512, key); }`, "", "")
	files["lib/sign/MacSigner.java"] = strings.Replace(files["lib/sign/MacSigner.java"],
		"    public byte[] sign", "    MacSigner(byte[] key) { this(\"LEGACY\", \"HmacSHA1\", key); }\n    public byte[] sign", 1)
	files["lib/sign/Names.java"] = "package lib.sign;\nfinal class Names { static final String SHA512 = \"HmacSHA512\"; }\n"
	graph := parseInlineJavaFiles(t, files)
	assertValueSet(t, argumentSourceOf(t, graph, "(MacSigner).sign#", "mac#3", 0), sourceNodeExpression,
		`"HmacSHA1"`, `"HmacSHA256"`, `"HmacSHA384"`, `"HmacSHA512"`)
}

func TestJavaFieldValueSet_StaysUnresolved(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		files map[string]string
	}{
		{"a construction passes an unknown value", signerFiles(`    public static Signer any(String jca, byte[] key) { return new MacSigner("X", jca, key); }`, "", "")},
		{"the subclass constructor is public", signerFiles("", "public ", "public ")},
		{"the subclass constructor is protected", signerFiles("", "public ", "protected ")},
		{"an anonymous subclass overrides the getter", signerFiles(`    static Signer weak(byte[] key) { return new MacSigner("W", "HmacSHA256", key) { @Override public String getJcaName() { return "HmacMD5"; } }; }`, "", "")},
		{"a subclass overrides the getter", func() map[string]string {
			files := signerFiles("", "", "")
			files["lib/sign/WeakSigner.java"] = "package lib.sign;\nclass WeakSigner extends MacSigner {\n    private WeakSigner(byte[] key) { super(\"W\", \"HmacSHA256\", key); }\n    @Override public String getJcaName() { return \"HmacMD5\"; }\n}\n"
			return files
		}()},
		{"the field is not final and a method reassigns it", map[string]string{
			"lib/sign/Signer.java": strings.Replace(strings.Replace(javaSignerBaseSrc, "private final String jcaName;", "private String jcaName;", 1), "%s",
				`    void downgrade() { this.jcaName = "HmacMD5"; }`, 1),
			"lib/sign/MacSigner.java": strings.Replace(strings.Replace(javaMacSignerTemplate, "%s", "", 1), "%s", "", 1),
			"lib/sign/Engine.java":    javaEngineSrc,
		}},
		{"a constructor overloaded by arity passes an unknown value", func() map[string]string {
			files := signerFiles("", "", "")
			files["lib/sign/MacSigner.java"] = strings.Replace(files["lib/sign/MacSigner.java"],
				"    public byte[] sign", "    MacSigner(String id, String jca, int size) { this(id, System.getProperty(\"mac\"), new byte[size]); }\n    public byte[] sign", 1)
			return files
		}()},
		{"a constructor is variadic", func() map[string]string {
			// new MacSigner("B", "HmacMD5") runs the three-parameter
			// constructor, though a call keyed by its arity names two.
			files := signerFiles(`    static Signer bare() { return new MacSigner("B", "HmacMD5"); }`, "", "")
			files["lib/sign/MacSigner.java"] = strings.Replace(files["lib/sign/MacSigner.java"], "byte[] key) {", "byte[]... key) {", 1)
			return files
		}()},
		{"the super call passes an expression", func() map[string]string {
			files := signerFiles("", "", "")
			files["lib/sign/MacSigner.java"] = strings.Replace(files["lib/sign/MacSigner.java"], "super(id, jca);", "super(id, jca.trim());", 1)
			return files
		}()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			graph := parseInlineJavaFiles(t, tt.files)
			if node := argumentSourceOf(t, graph, "(MacSigner).sign#", "mac#3", 0); node.Type != sourceNodeCallResult || len(node.MayValues) != 0 {
				t.Fatalf("argument source = %+v, want the unresolved call", node)
			}
		})
	}
}

// Constructors overloaded by arity are keyed by their parameter types, and a
// construction names only its arity, so it may build the class through any
// of them: the set is what every one of them passes up.
func TestJavaFieldValueSet_ArityOverloadedConstructors(t *testing.T) {
	t.Parallel()
	files := signerFiles(`    public static Signer macText(String key) { return new MacSigner("M512", "HmacSHA512", key); }`, "", "")
	files["lib/sign/MacSigner.java"] = `package lib.sign;
class MacSigner extends Signer {
    private final byte[] key;
    MacSigner(Engine engine, String id, String jca, byte[] key) {
        super(id, jca);
        this.key = key;
    }
    MacSigner(String id, String jca, byte[] key) { this(new Engine(), id, jca, key); }
    MacSigner(String id, String jca, String key) { this(new Engine(), id, jca, key.getBytes()); }
    MacSigner(String id, int size) { this(id, "HmacSHA1", new byte[size]); }
    public byte[] sign(byte[] data) throws Exception { return Engine.mac(getJcaName(), key, data); }
}
`
	graph := parseInlineJavaFiles(t, files)
	assertValueSet(t, argumentSourceOf(t, graph, "(MacSigner).sign#", "mac#3", 0), sourceNodeExpression,
		`"HmacSHA1"`, `"HmacSHA256"`, `"HmacSHA384"`, `"HmacSHA512"`)
}

// A this(...) call names its target only by arity too: every overload of that
// arity counts.
func TestJavaFieldValueSet_ArityOverloadedDelegationTarget(t *testing.T) {
	t.Parallel()
	files := signerFiles("", "", "")
	files["lib/sign/MacSigner.java"] = `package lib.sign;
class MacSigner extends Signer {
    private final byte[] key;
    MacSigner(String id, String jca, byte[] key, int rounds) {
        super(id, jca);
        this.key = key;
    }
    MacSigner(String id, String jca, String key, int rounds) {
        super(id, "HmacSHA1");
        this.key = key.getBytes();
    }
    MacSigner(String id, String jca, byte[] key) { this(id, jca, key, 1); }
    public byte[] sign(byte[] data) throws Exception { return Engine.mac(getJcaName(), key, data); }
}
`
	graph := parseInlineJavaFiles(t, files)
	assertValueSet(t, argumentSourceOf(t, graph, "(MacSigner).sign#", "mac#3", 0), sourceNodeExpression,
		`"HmacSHA1"`, `"HmacSHA256"`, `"HmacSHA384"`)
}

// A construction names its target only by arity, but a string literal cannot
// fill a parameter whose type is a class the graph declares: the overload
// taking the engine first is not a target of new MacSigner("P", ...), so its
// third parameter, filled here by a call, does not leave the set unknown.
func TestJavaFieldValueSet_ArityOverloadExcludedByLiteralArgument(t *testing.T) {
	t.Parallel()
	files := signerFiles(`    public static Signer pss(byte[] key) { return new MacSigner("P", "RSASSA-PSS", Spec.of(32), key); }`, "", "")
	files["lib/sign/MacSigner.java"] = `package lib.sign;
class MacSigner extends Signer {
    private final byte[] key;
    MacSigner(Engine engine, String id, String jca, Spec spec, byte[] key) {
        super(id, jca);
        this.key = key;
    }
    MacSigner(Engine engine, String id, String jca, byte[] key) { this(engine, id, jca, null, key); }
    MacSigner(String id, String jca, Spec spec, byte[] key) { this(new Engine(), id, jca, spec, key); }
    MacSigner(String id, String jca, byte[] key) { this(new Engine(), id, jca, null, key); }
    public byte[] sign(byte[] data) throws Exception { return Engine.mac(getJcaName(), key, data); }
}
`
	files["lib/sign/Spec.java"] = "package lib.sign;\nfinal class Spec { static Spec of(int n) { return new Spec(); } }\n"
	graph := parseInlineJavaFiles(t, files)
	assertValueSet(t, argumentSourceOf(t, graph, "(MacSigner).sign#", "mac#3", 0), sourceNodeExpression,
		`"HmacSHA256"`, `"HmacSHA384"`, `"RSASSA-PSS"`)
}

// The base class itself can be subclassed and built outside the code the
// graph holds (its constructor is protected), so a receiver typed as the base
// stays unresolved even though every visible construction is known.
func TestJavaFieldValueSet_OpenBaseReceiverStaysUnresolved(t *testing.T) {
	t.Parallel()
	files := signerFiles("", "", "")
	files["lib/sign/Use.java"] = "package lib.sign;\nclass Use {\n    void run(Signer s) throws Exception { javax.crypto.Mac.getInstance(s.getJcaName()); }\n}\n"
	graph := parseInlineJavaFiles(t, files)
	if node := argumentSourceOf(t, graph, "(Use).run#", "getInstance#1", 0); node.Type != sourceNodeCallResult || len(node.MayValues) != 0 {
		t.Fatalf("argument source = %+v, want the unresolved call", node)
	}
}

// Invented enum in the shape of a JWS algorithm table.

const javaMacAlgEnumSrc = `package lib.jws;
public enum MacAlg {
    M256("M256", "HMAC 256", "HmacSHA256"),
    M384("M384", "HMAC 384", "HmacSHA384"),
    M512("M512", "HMAC 512", "HmacSHA512")%s;
    private final String value;
    private final String description;
    private final String jcaName;
    MacAlg(String value, String description, String jcaName) {
        this.value = value;
        this.description = description;
        this.jcaName = jcaName;
    }
    public String getJcaName() { return jcaName; }
}
`

const javaMacAlgUseSrc = `package lib.jws;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
class MacUse {
    private final MacAlg alg;
    MacUse(MacAlg alg) { this.alg = alg; }
    void byParameter(MacAlg a) throws Exception { Mac.getInstance(a.getJcaName()); }
    void byField() throws Exception { Mac.getInstance(alg.getJcaName()); }
    void byThisField() throws Exception { Mac.getInstance(this.alg.getJcaName()); }
    void byConstant() throws Exception { Mac.getInstance(MacAlg.M384.getJcaName()); }
    void concat(MacAlg a) throws Exception { SecretKeyFactory.getInstance("PBKDF2With" + a.getJcaName()); }
    void concatLocal(MacAlg a) throws Exception { String name = "PBKDF2With" + a.getJcaName(); SecretKeyFactory.getInstance(name); }
    void literals() throws Exception { SecretKeyFactory.getInstance("PBKDF2With" + "HmacSHA1"); }
    void constant() throws Exception { SecretKeyFactory.getInstance("PBKDF2With" + Prf.SHA1); }
    void unknown(String prf) throws Exception { SecretKeyFactory.getInstance("PBKDF2With" + prf); }
    void number() throws Exception { SecretKeyFactory.getInstance("PBKDF2WithHmacSHA" + 256); }
    void product(MacAlg a, MacAlg b, MacAlg c) throws Exception { SecretKeyFactory.getInstance(a.getJcaName() + b.getJcaName() + c.getJcaName()); }
}
`

func macAlgFiles(constants string) map[string]string {
	return map[string]string{
		"lib/jws/MacAlg.java": strings.Replace(javaMacAlgEnumSrc, "%s", constants, 1),
		"lib/jws/MacUse.java": javaMacAlgUseSrc,
		"lib/jws/Prf.java":    "package lib.jws;\nfinal class Prf { static final String SHA1 = \"HmacSHA1\"; }\n",
	}
}

func TestJavaEnumAccessorValueSet(t *testing.T) {
	t.Parallel()
	graph := parseInlineJavaFiles(t, macAlgFiles(""))
	all := []string{`"HmacSHA256"`, `"HmacSHA384"`, `"HmacSHA512"`}
	assertValueSet(t, argumentSourceOf(t, graph, "(MacUse).byParameter#", "getInstance#1", 0), sourceNodeExpression, all...)
	assertValueSet(t, argumentSourceOf(t, graph, "(MacUse).byField#", "getInstance#1", 0), sourceNodeExpression, all...)
	assertValueSet(t, argumentSourceOf(t, graph, "(MacUse).byThisField#", "getInstance#1", 0), sourceNodeExpression, all...)
	assertSingleValue(t, argumentSourceOf(t, graph, "(MacUse).byConstant#", "getInstance#1", 0), sourceNodeField, `"HmacSHA384"`)
}

// A constant passing null for the field makes null one of the values the
// accessor yields; a concatenation over that set stays unresolved, since the
// fold reads only strings into one.
func TestJavaEnumAccessorValueSet_NullConstant(t *testing.T) {
	t.Parallel()
	graph := parseInlineJavaFiles(t, macAlgFiles(`,
    NONE("none", "no MAC", null)`))
	assertValueSet(t, argumentSourceOf(t, graph, "(MacUse).byParameter#", "getInstance#1", 0), sourceNodeExpression,
		`"HmacSHA256"`, `"HmacSHA384"`, `"HmacSHA512"`, "null")
	if node := argumentSourceOf(t, graph, "(MacUse).concat#", "getInstance#1", 0); len(node.MayValues) != 0 {
		t.Fatalf("argument source = %+v, want the concatenation left as parsed", node)
	}
}

// An enum nested in a class, named by its simple name inside that class: the
// call's target names the enum without its enclosing class, and the receiver's
// declared type resolves it. name() is not declared in the source at all.
func TestJavaEnumAccessorValueSet_NestedEnum(t *testing.T) {
	t.Parallel()
	graph := parseInlineJavaFiles(t, map[string]string{"lib/pw/Encoder.java": `package lib.pw;
import javax.crypto.SecretKeyFactory;
public class Encoder {
    private final Kdf fallback = Kdf.PBKDF2WithHmacSHA1;
    public void set(Kdf kdf) throws Exception {
        String name = kdf.name();
        SecretKeyFactory.getInstance(name);
        SecretKeyFactory.getInstance(kdf.jca());
    }
    public enum Kdf {
        PBKDF2WithHmacSHA1("HmacSHA1"), PBKDF2WithHmacSHA256("HmacSHA256");
        private final String jca;
        Kdf(String jca) { this.jca = jca; }
        public String jca() { return jca; }
    }
}
`})
	byName := argumentSourceOf(t, graph, "(Encoder).set#", "getInstance#1", 0)
	if byName.Type != sourceNodeVariable || len(byName.SourceNodes) != 1 {
		t.Fatalf("argument source = %+v, want the local with its initializer", byName)
	}
	assertValueSet(t, byName.SourceNodes[0], sourceNodeExpression, `"PBKDF2WithHmacSHA1"`, `"PBKDF2WithHmacSHA256"`)
	var accessor SourceNode
	for key, decl := range graph.Functions {
		if !strings.Contains(key, "(Encoder).set#") {
			continue
		}
		for _, call := range decl.Calls {
			if call.Callee.Name == "getInstance#1" && len(call.ArgumentSources[0]) == 1 && call.ArgumentSources[0][0].Type != sourceNodeVariable {
				accessor = call.ArgumentSources[0][0]
			}
		}
	}
	assertValueSet(t, accessor, sourceNodeExpression, `"HmacSHA1"`, `"HmacSHA256"`)
}

func TestJavaEnumAccessorValueSet_StaysUnresolved(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, constants string }{
		{"a constant body overrides the accessor", `,
    WEAK("W", "weak", "HmacSHA256") { @Override public String getJcaName() { return "HmacMD5"; } }`},
		{"a constant passes a non-literal argument", `,
    DYN("D", "dynamic", System.getProperty("mac"))`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			graph := parseInlineJavaFiles(t, macAlgFiles(tt.constants))
			if node := argumentSourceOf(t, graph, "(MacUse).byParameter#", "getInstance#1", 0); node.Type != sourceNodeCallResult || len(node.MayValues) != 0 {
				t.Fatalf("argument source = %+v, want the unresolved call", node)
			}
		})
	}
}

func TestJavaConcatenationValueSet(t *testing.T) {
	t.Parallel()
	graph := parseInlineJavaFiles(t, macAlgFiles(""))
	all := []string{`"PBKDF2WithHmacSHA256"`, `"PBKDF2WithHmacSHA384"`, `"PBKDF2WithHmacSHA512"`}
	assertValueSet(t, argumentSourceOf(t, graph, "(MacUse).concat#", "getInstance#1", 0), sourceNodeExpression, all...)
	local := argumentSourceOf(t, graph, "(MacUse).concatLocal#", "getInstance#1", 0)
	if local.Type != sourceNodeVariable || len(local.SourceNodes) != 1 {
		t.Fatalf("argument source = %+v, want the local with its initializer", local)
	}
	assertValueSet(t, local.SourceNodes[0], sourceNodeExpression, all...)
	assertSingleValue(t, argumentSourceOf(t, graph, "(MacUse).literals#", "getInstance#1", 0), sourceNodeValue, `"PBKDF2WithHmacSHA1"`)
	assertSingleValue(t, argumentSourceOf(t, graph, "(MacUse).constant#", "getInstance#1", 0), sourceNodeValue, `"PBKDF2WithHmacSHA1"`)
}

func TestJavaConcatenationValueSet_StaysUnresolved(t *testing.T) {
	t.Parallel()
	graph := parseInlineJavaFiles(t, macAlgFiles(""))
	for _, fn := range []string{"(MacUse).unknown#", "(MacUse).number#", "(MacUse).product#"} {
		node := argumentSourceOf(t, graph, fn, "getInstance#1", 0)
		if len(node.MayValues) != 0 || (node.Type == sourceNodeValue && !strings.Contains(node.Value, "+")) {
			t.Errorf("%s: argument source = %+v, want it left as parsed", fn, node)
		}
	}
}
