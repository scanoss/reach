// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/vulnreach/affected"
)

// A component that runs a handler on a thread pool hands the handler to a
// task's constructor and the pool calls it through the task's function
// pointer (ehttp 1.0.6: `new Task(read_func, tdata)`, then
// `(*m_fn_ptr)(m_arg)`). The handler is as reachable as the function that
// builds the task, in each shape a constructor takes it.
var poolKey = ComponentKey{Purl: "pkg:github/acme/pool", Version: "1.0.0"}

func poolLib(build string) map[string]string {
	return map[string]string{
		"src/pool.h": `#pragma once
#include <memory>
class Task {
public:
    Task(void (*fn)(void *), void *arg);
    void run();
private:
    void (*m_fn)(void *);
    void *m_arg;
};
void pool_add(Task *t);
void pool_add_value(Task t);
int serve(int fd);
`,
		"src/pool.cpp": `#include "pool.h"
Task::Task(void (*fn)(void *), void *arg) : m_fn(fn), m_arg(arg) {}
void Task::run() { (*m_fn)(m_arg); }
void pool_add(Task *t) { t->run(); }
void pool_add_value(Task t) { t.run(); }
static int parse_request(void *data) { return data != nullptr; }
void read_func(void *data) { parse_request(data); }
void idle_func(void *data) { parse_request(data); }
int serve(int fd) {
    void *tdata = &fd;
    ` + build + `
    return 0;
}
`,
	}
}

func TestCPPConstructorCallbackReachable(t *testing.T) {
	app := map[string]string{
		"src/main.cpp": `#include "pool.h"
int main() { return serve(0); }
`,
	}
	card := &Card{
		RuleID: RuleIDPrefix + "CVE-TEST-READ", Advisory: "CVE-TEST-READ", PURL: poolKey.Purl,
		Affected: affected.Affected{Versions: []string{poolKey.Version}},
		Targets:  []Target{{Function: "parse_request", File: "src/pool.cpp", Role: RoleRootCause}},
	}
	verdict := func(build string) AdvisoryVerdict {
		appExport, _ := buildNativeExport(t, "cpp", nativeAppModule, app)
		libExport, _ := buildNativeExport(t, "cpp", "pool", poolLib(build))
		r := mustAnalyze(t, Input{
			Dependencies: []appreach.Dependency{{Purl: poolKey.Purl, Version: poolKey.Version, Direct: true}},
			Fragments:    map[ComponentKey]Fragment{poolKey: libExport.ToFragment(poolKey)},
			CallSites:    &appExport,
			Cards:        &CardSet{Cards: []*Card{card}},
		})
		return verdictOf(t, r, "CVE-TEST-READ")
	}
	for name, build := range map[string]string{
		"new paren":    `pool_add(new Task(read_func, tdata));`,
		"new brace":    `pool_add(new Task{read_func, tdata});`,
		"direct init":  `Task task(read_func, tdata); pool_add(&task);`,
		"brace init":   `Task task{read_func, tdata}; pool_add(&task);`,
		"temporary":    `pool_add_value(Task{read_func, tdata});`,
		"make_unique":  `auto task = std::make_unique<Task>(read_func, tdata); pool_add(task.get());`,
		"plain call":   `pool_add_value(Task(read_func, tdata));`,
		"assigned new": `Task *task = new Task(read_func, tdata); pool_add(task);`,
	} {
		if v := verdict(build); v.Verdict != Reachable {
			t.Errorf("%s: verdict %s (%s), want reachable", name, v.Verdict, v.Reason)
		}
	}
	// The handler no task is built with stays unreachable.
	if v := verdict(`(void)tdata;`); v.Verdict != Unreachable {
		t.Errorf("no task: verdict %s (%s), want unreachable", v.Verdict, v.Reason)
	}
}
