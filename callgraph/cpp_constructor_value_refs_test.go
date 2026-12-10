// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"sort"
	"testing"
)

// A C++ function handed to a constructor is handed out as a value: whatever
// object it builds can call it (ehttp's `new Task(read_func, tdata)`, run by
// a thread pool through `(*m_fn_ptr)(m_arg)`, CVE-2023-52266). Each shape that
// passes a function to a constructor gives the function a caller, the
// function that writes it, or <varinit:file> at file scope.
func TestCPPConstructorArgumentsReferenceFunctions(t *testing.T) {
	t.Parallel()
	graph := buildCPPProject(t, map[string]string{
		"src/main.cpp": `#include <memory>
#include <vector>

struct Task { Task(void (*fn)(void *), void *arg); };
struct Agg { void (*fn)(void *); void *arg; };
namespace ns { void qualified_cb(void *) {} }

void ctor_var_cb(void *) {}
void ctor_var_one_cb(void *) {}
void ctor_expr_cb(void *) {}
void ctor_var_qualified_cb(void *) {}
void new_paren_cb(void *) {}
void new_brace_cb(void *) {}
void brace_var_cb(void *) {}
void compound_cb(void *) {}
void compound_stmt_cb(void *) {}
void make_unique_cb(void *) {}
void emplace_cb(void *) {}
void temporary_cb(void *) {}
void aggregate_cb(void *) {}
void nested_new_cb(void *) {}
void member_paren_cb(void *) {}
void member_brace_cb(void *) {}
void global_ctor_cb(void *) {}
void global_new_cb(void *) {}
void global_compound_cb(void *) {}
void global_make_cb(void *) {}

static Task global_ctor(global_ctor_cb, nullptr);
static Task *global_new = new Task(global_new_cb, nullptr);
static Task global_compound = Task{global_compound_cb, nullptr};
static auto global_make = std::make_unique<Task>(global_make_cb, nullptr);

void submit(Task *t);
void submit_value(Task t);

void ctor_var(void *d) { Task t(ctor_var_cb, d); }
void ctor_var_one() { Task t(ctor_var_one_cb); }
void ctor_expr(void *d) { Task t(&ctor_expr_cb, d); }
void ctor_var_qualified(void *d) { Task t(ns::qualified_cb, d); }
void new_paren(void *d) { Task *t = new Task(new_paren_cb, d); submit(t); }
void new_brace(void *d) { submit(new Task{new_brace_cb, d}); }
void brace_var(void *d) { Task t{brace_var_cb, d}; }
void compound(void *d) { Task t = Task{compound_cb, d}; }
void compound_stmt(void *d) { submit_value(Task{compound_stmt_cb, d}); }
void make_unique_(void *d) { auto t = std::make_unique<Task>(make_unique_cb, d); }
void emplace(std::vector<Task> &v, void *d) { v.emplace_back(emplace_cb, d); }
void temporary(void *d) { submit_value(Task(temporary_cb, d)); }
void aggregate(void *d) { Agg a = {aggregate_cb, d}; }
void nested_new(void *d) { submit(new Task(nested_new_cb, new Agg{nullptr, d})); }

struct Holder {
    Holder() : paren_(member_paren_cb, nullptr), brace_{member_brace_cb, nullptr} {}
    Task paren_;
    Task brace_;
};
`,
	})
	varinit := "proj/src/main.cpp.<varinit:main>"
	want := map[string]string{
		"ctor_var_cb":        "proj/src.ctor_var",
		"ctor_expr_cb":       "proj/src.ctor_expr",
		"ctor_var_one_cb":    "proj/src.ctor_var_one",
		"(ns).qualified_cb":  "proj/src.ctor_var_qualified",
		"new_paren_cb":       "proj/src.new_paren",
		"new_brace_cb":       "proj/src.new_brace",
		"brace_var_cb":       "proj/src.brace_var",
		"compound_cb":        "proj/src.compound",
		"compound_stmt_cb":   "proj/src.compound_stmt",
		"make_unique_cb":     "proj/src.make_unique_",
		"emplace_cb":         "proj/src.emplace",
		"temporary_cb":       "proj/src.temporary",
		"aggregate_cb":       "proj/src.aggregate",
		"nested_new_cb":      "proj/src.nested_new",
		"member_paren_cb":    "proj/src.(Holder).Holder",
		"member_brace_cb":    "proj/src.(Holder).Holder",
		"global_ctor_cb":     varinit,
		"global_new_cb":      varinit,
		"global_compound_cb": varinit,
		"global_make_cb":     varinit,
	}
	for callee, caller := range want {
		key := "proj/src." + callee
		got := append([]string(nil), graph.Callers[key]...)
		sort.Strings(got)
		if !containsString(got, caller) {
			t.Errorf("callers of %s = %v, want %s", key, got, caller)
		}
	}
}

// A declaration a function body reads as a prototype only when every
// argument is a bare name: one whose parameters carry names or types the
// file declares as types (`Task t(Agg a)`, `Task t(Agg)`) is a declaration,
// and names no function. At file scope a prototype stays one
// (`Task make(Agg);`).
func TestCPPConstructorArgumentsTypesAreNoReference(t *testing.T) {
	t.Parallel()
	graph := buildCPPProject(t, map[string]string{
		"src/main.cpp": `struct Task { Task(int); };
struct Agg {};
Task make(Agg);
Task make2(Opaque);
void body() {
    Task t(Agg a);
    Task u(Agg);
}
`,
	})
	for key, callers := range graph.Callers {
		if id, err := ParseFunctionID(key); err == nil && (id.Name == "Agg" || id.Name == "Opaque" || id.Name == "a") {
			t.Errorf("%s is a type or a parameter, but has callers %v", key, callers)
		}
	}
}
