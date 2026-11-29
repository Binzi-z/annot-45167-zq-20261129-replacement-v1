package audit

import (
	"sort"
)

// Site is one synthetic verification site. A site holds a copy of the
// compressed issuance log and its own revocation book; the two sites in the
// task differ only in how they reference revocations (compressed segments vs
// original leaves) and in which queue generation they serve.
type Site struct {
	Name string
	Log  Submission
	// RevokedLeaves records revocations by ORIGINAL leaf number, regardless
	// of how the site's log compresses them.
	RevokedLeaves map[int64]int // leaf -> era
}

// NewSite builds a site from a submission and a revocation registry.
func NewSite(name string, sub Submission, rev map[int64]int) *Site {
	cp := make(map[int64]int, len(rev))
	for k, v := range rev {
		cp[k] = v
	}
	log := Submission{Entries: append([]IssuanceEntry(nil), sub.Entries...)}
	return &Site{Name: name, Log: log, RevokedLeaves: cp}
}

// ResolveCoverage resolves the site's compressed log to valid coverage for a
// purpose and a queue generation, applying the site's revocation book.
// Revocations are matched by ORIGINAL leaf number, so a compressed segment
// that covers a revoked leaf is split around it. This is the join between a
// site that only kept compressed intervals and a site whose revocation
// records speak in original leaf numbers.
func (s *Site) ResolveCoverage(purpose string, queue uint64) []Span {
	var raw []Span
	for _, e := range s.Log.Entries {
		if e.Purpose != purpose || e.Queue != queue {
			continue
		}
		raw = append(raw, splitOutRevoked(e.Span, s.RevokedLeaves)...)
	}
	return Canonicalize(raw)
}

// SplitAt splits [lo,hi) at leaf, returning the left and right remainder as
// aligned segments (the leaf itself is excluded).
func SplitAt(s Span, leaf int64) []Span {
	var out []Span
	if leaf > s.Lo {
		out = append(out, Decompose(s.Lo, leaf)...)
	}
	if leaf+1 < s.Hi {
		out = append(out, Decompose(leaf+1, s.Hi)...)
	}
	return out
}

// Aggregate merges the valid coverage of several sites for one purpose and
// queue generation. Revocation is global: a leaf revoked at ANY site is
// removed from EVERY site's contribution, even when that site only kept a
// compressed interval covering it. The per-leaf join uses the original leaf
// numbers, then re-compresses within this (purpose, queue) layer only.
// Coverage from different purposes is never merged, even when leaves
// coincide.
func Aggregate(sites []*Site, purpose string, queue uint64) []Span {
	// Combined revocation book across all sites.
	revoked := map[int64]int{}
	for _, s := range sites {
		for leaf, era := range s.RevokedLeaves {
			if cur, ok := revoked[leaf]; !ok || era < cur {
				revoked[leaf] = era
			}
		}
	}
	var raw []Span
	for _, s := range sites {
		for _, e := range s.Log.Entries {
			if e.Purpose != purpose || e.Queue != queue {
				continue
			}
			raw = append(raw, splitOutRevoked(e.Span, revoked)...)
		}
	}
	return Canonicalize(raw)
}

// splitOutRevoked removes every leaf of the (global) revocation book from a
// single aligned segment, returning the surviving aligned pieces.
func splitOutRevoked(s Span, revoked map[int64]int) []Span {
	if len(revoked) == 0 {
		return []Span{s}
	}
	var leaves []int64
	for l := range revoked {
		if l >= s.Lo && l < s.Hi {
			leaves = append(leaves, l)
		}
	}
	if len(leaves) == 0 {
		return []Span{s}
	}
	sort.Slice(leaves, func(i, j int) bool { return leaves[i] < leaves[j] })
	cur := s.Lo
	var out []Span
	for _, l := range leaves {
		if l > cur {
			out = append(out, Decompose(cur, l)...)
		}
		cur = l + 1
	}
	if cur < s.Hi {
		out = append(out, Decompose(cur, s.Hi)...)
	}
	return out
}
