// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package vulnreach answers, for each advisory that affects a dependency of
// an application, whether the application reaches the vulnerable code and
// whether the conditions the advisory needs hold. It is the vulnerability
// domain of reach, built like cryptoreach on the domain-neutral engine in
// appreach and graphfrag.
//
// An advisory is a card (scanoss-cards/3 with the vuln keys, see
// docs/VULNREACH.md): the versions it affects, the functions that carry the
// flaw (targets) and the conditions under which calling them is exploitable.
// The package loads cards (LoadDir), attaches their targets to the library
// fragments that are in range (ResolveTargets), evaluates conditions over
// the stitched closure (Condition.Evaluate) and returns one verdict per
// dependency and advisory (Analyze).
//
// Verdicts fail closed: a verdict of unreachable is only ever returned when
// the search was complete. See Verdict.
package vulnreach
