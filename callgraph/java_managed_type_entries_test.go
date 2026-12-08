// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

// A DI container creates its beans itself, so no application code calls their
// constructors. The constructors and initializer code of a class the catalog
// names as a managed type, and a constructor annotated for injection, are
// framework entries; a plain class's constructor is not.
func TestEntryFramework_JavaManagedTypeConstructors(t *testing.T) {
	t.Parallel()
	springComponent := `package app;

import java.security.SecureRandom;
import org.springframework.stereotype.Component;

@Component
public class SessionState {
    private final byte[] secret = new byte[32];

    public SessionState() {
        new SecureRandom().nextBytes(secret);
    }

    byte[] secret() { return secret; }
}
`
	cdiBean := `package app;

import jakarta.enterprise.context.ApplicationScoped;

@ApplicationScoped
public class KeyHolder {
    public KeyHolder() {
        init();
    }

    private void init() {}
}
`
	injectCtor := `package app;

import javax.inject.Inject;

public class Signer {
    private final Object lock = new Object();

    @Inject
    public Signer(Object dependency) {}

    public Signer() {}
}
`
	plain := `package app;

public class Plain {
    private final Object lock = new Object();

    public Plain() {
        work();
    }

    void work() {}
}
`
	foreignComponent := `package app;

import com.acme.stereotype.Component;

@Component
public class Lookalike {
    public Lookalike() {}
}
`
	ejb := `package app;

import jakarta.ejb.Stateless;

@Stateless
public class Ledger {
    public Ledger() {}
}
`
	micronaut := `package app;

import jakarta.inject.Singleton;

@Singleton
public class Clock {
    { tick(); }

    void tick() {}
}
`
	for _, tc := range []struct{ name, src, function, want string }{
		{"spring component constructor", springComponent, "<init>#0", "spring"},
		{"spring component field initializer", springComponent, "<clinit>#0", "spring"},
		{"spring component method", springComponent, "secret#0", ""},
		{"cdi bean constructor", cdiBean, "<init>#0", "cdi"},
		{"inject constructor", injectCtor, "<init>#1", "jakarta-inject"},
		{"inject constructor's class initializer", injectCtor, "<clinit>#0", "jakarta-inject"},
		{"other constructor of an inject class", injectCtor, "<init>#0", ""},
		{"plain constructor", plain, "<init>#0", ""},
		{"plain field initializer", plain, "<clinit>#0", ""},
		{"annotation of another package", foreignComponent, "<init>#0", ""},
		{"ejb session bean", ejb, "<init>#0", "ejb"},
		{"jsr-330 singleton initializer block", micronaut, "<clinit>#0", "jakarta-inject"},
	} {
		if got := javaEntryFrameworkOf(t, tc.src, tc.function); got != tc.want {
			t.Errorf("%s: %s framework %q, want %q", tc.name, tc.function, got, tc.want)
		}
	}
}

// javaEntryFrameworkOf is javaEntryFramework for a function named by its full
// name with arity (<init>#1), so constructor overloads are told apart.
func javaEntryFrameworkOf(t *testing.T, src, name string) string {
	t.Helper()
	graph := parseInlineJavaFiles(t, map[string]string{"src/Main.java": src})
	var decl *FunctionDecl
	for _, fn := range graph.Functions {
		if fn.ID.Name == name {
			decl = fn
		}
	}
	if decl == nil {
		t.Fatalf("no function %s", name)
	}
	mark, ok := NewTracer(graph, ".").EntryPoint(decl, nil)
	if !ok {
		return ""
	}
	return mark.Framework
}

// managedBeanApp is a Spring application whose controller is injected a bean
// and never constructs it. state is the bean's source; digest is reached only
// from code that runs when the bean is constructed.
func managedBeanApp(state string) scopeCase {
	return scopeCase{ecosystem: "java", parser: javaParser, target: "digest", dirs: []string{"src/main/java"}, files: map[string]string{
		"pom.xml": "<project/>\n",
		"src/main/java/app/Api.java": `package app;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class Api {
    private final State state;

    Api(State state) { this.state = state; }

    @GetMapping("/tag")
    public String tag() { return state.tag(); }
}
`,
		"src/main/java/app/Digests.java": `package app;

import java.security.MessageDigest;

final class Digests {
    static byte[] digest(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }
}
`,
		"src/main/java/app/State.java": state,
	}}
}

// wantFrameworkRoot asserts a chain rooted at name as a framework entry.
func wantFrameworkRoot(t *testing.T, trace CondensedTrace, name string) {
	t.Helper()
	for _, chain := range trace.Chains {
		if chain.Steps[0].Function.Name == name && chain.RootKind == RootKindFrameworkEntry {
			return
		}
	}
	t.Fatalf("chains rooted at %v, want one rooted at %s[framework_entry]", rootNames(trace), name)
}

// TestManagedBeanConstructionIsAFrameworkRoot: what a bean's constructor,
// field initializers and initializer blocks reach is reached from a framework
// entry, since the container constructs the bean. An unannotated class nobody
// constructs gets no framework root.
func TestManagedBeanConstructionIsAFrameworkRoot(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ state, root string }{
		"constructor": {root: "<init>#0", state: `package app;

import org.springframework.stereotype.Component;

@Component
public class State {
    public State() throws Exception {
        Digests.digest(new byte[32]);
    }

    String tag() { return ""; }
}
`},
		"field initializer": {root: "<clinit>#0", state: `package app;

import org.springframework.stereotype.Component;

@Component
public class State {
    private final byte[] tagKey = digestOf();

    String tag() { return ""; }

    private static byte[] digestOf() {
        try { return Digests.digest(new byte[32]); } catch (Exception e) { return null; }
    }
}
`},
		"initializer block": {root: "<clinit>#0", state: `package app;

import org.springframework.stereotype.Component;

@Component
public class State {
    private byte[] tagKey;

    {
        try { tagKey = Digests.digest(new byte[32]); } catch (Exception e) { tagKey = null; }
    }

    String tag() { return ""; }
}
`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantFrameworkRoot(t, managedBeanApp(tc.state).trace(t), tc.root)
		})
	}

	t.Run("unannotated class", func(t *testing.T) {
		t.Parallel()
		trace := managedBeanApp(`package app;

public class State {
    public State() throws Exception {
        Digests.digest(new byte[32]);
    }

    String tag() { return ""; }
}
`).trace(t)
		for _, chain := range trace.Chains {
			if chain.RootKind == RootKindFrameworkEntry {
				t.Fatalf("chains rooted at %v, want no framework root: nothing creates a plain class", rootNames(trace))
			}
		}
	})
}

// TestJavaInstanceInitializerBlocks: a class's instance initializer block runs
// at construction, so its calls belong to the class's initializer code
// (<clinit>). An anonymous class's block is left to the method that creates
// the instance, which already owns its calls.
func TestJavaInstanceInitializerBlocks(t *testing.T) {
	t.Parallel()
	graph := parseInlineJavaFiles(t, map[string]string{"src/A.java": `package app;

import java.util.HashMap;

public class A {
    { register(); }

    Object table() {
        return new HashMap<String, String>() {{ put("a", helper()); }};
    }

    static void register() {}

    static String helper() { return ""; }
}
`})
	calls := map[string][]string{}
	for key, fn := range graph.Functions {
		for _, call := range fn.Calls {
			calls[key] = append(calls[key], call.Raw)
		}
	}
	if got := calls["app.(A).<clinit>#0"]; len(got) != 1 || got[0] != "register" {
		t.Errorf("A.<clinit> calls %v, want [register]", got)
	}
	if got, ok := calls["app.(A$1).<clinit>#0"]; ok {
		t.Errorf("anonymous class A$1 has <clinit> calls %v, want none", got)
	}
	if got := calls["app.(A).table#0"]; len(got) != 3 {
		t.Errorf("A.table calls %v, want new HashMap, put and helper", got)
	}
}
