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
		{"two constructors of one arity", func() map[string]string {
			files := signerFiles("", "", "")
			files["lib/sign/MacSigner.java"] = strings.Replace(files["lib/sign/MacSigner.java"],
				"    public byte[] sign", "    MacSigner(String id, String jca, int size) { this(id, \"HmacMD5\", new byte[size]); }\n    public byte[] sign", 1)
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
