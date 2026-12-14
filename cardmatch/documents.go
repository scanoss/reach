// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"iter"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
)

type cardDocument struct {
	doc        any
	err        error
	panicValue any
}

// A bad YAML scalar can panic. Replay it in file order inside tryCard, where
// the caller's SkipBadCards policy applies.
func (s *settings) parseDocument(path string) (d cardDocument) {
	defer func() { d.panicValue = recover() }()
	d.doc, d.err = s.loadYAML(path)
	return d
}

// Only YAML decoding runs concurrently. Rule validation, skip records and
// matcher caches stay on the calling goroutine, in the order pyGlob returned.
// Batches bound speculative work when an early file fails.
func (s *settings) cardDocuments(paths []string) iter.Seq2[string, cardDocument] {
	return func(yield func(string, cardDocument) bool) {
		workers := min(runtime.GOMAXPROCS(0), 4, len(paths))
		if !s.parallelLoad || workers < 2 {
			for _, path := range paths {
				if !yield(path, s.parseDocument(path)) {
					return
				}
			}
			return
		}

		for batch := range slices.Chunk(paths, workers*32) {
			docs := make([]cardDocument, len(batch))
			var next atomic.Uint32
			var wg sync.WaitGroup
			for range min(workers, len(batch)) {
				wg.Go(func() {
					for {
						i := int(next.Add(1)) - 1
						if i >= len(batch) {
							return
						}
						docs[i] = s.parseDocument(batch[i])
					}
				})
			}
			wg.Wait()
			for i, path := range batch {
				if !yield(path, docs[i]) {
					return
				}
			}
		}
	}
}
