package audit

import (
	"fmt"
	"sort"
)

// RefCoverage is the straightforward per-leaf reference implementation. It
// answers, for every leaf in [0,limit), whether that leaf is a valid and
// still-current credential for the purpose, by walking the era sequence one
// leaf at a time. There is no compression and no tree: every overlap,
// inherited revocation, and purpose entanglement is materialized explicitly.
//
// ValidRefCoverage is used by tests to cross-check the compressed coverage:
// the set of leaves covered by MaximalCover must equal the set of leaves
// RefCoverage marks valid.
func (ix *Index) RefCoverage(purpose string) []bool {
	limit := ix.Scenario.IndexLimit
	valid := make([]bool, limit)
	for l := int64(0); l < limit; l++ {
		valid[l] = ix.refLeafValid(l, purpose)
	}
	return valid
}

// refLeafValid decides validity of exactly one leaf by replaying the sites.
// A leaf is a valid credential for a purpose iff there exists a credential
// layer of that purpose at the leaf whose synthesized signature verifies,
// and the leaf has not been revoked (globally, by original leaf number).
func (ix *Index) refLeafValid(leaf int64, purpose string) bool {
	if _, revoked := ix.revokeEra[leaf]; revoked {
		return false
	}
	for _, m := range ix.ManifestsOf(leaf) {
		if m.Purpose == purpose && m.Sig == SigVerified {
			return true
		}
	}
	return false
}

// RefOverlaps enumerates every pair of submitted segments of the same
// purpose and queue whose leaves intersect, by expanding to leaves. It is
// the O(n^2) reference check for the test with tiny data.
func RefOverlaps(sub Submission) []string {
	type item struct {
		i int
		e IssuanceEntry
	}
	var byKey = map[string][]item{}
	for i, e := range sub.Entries {
		k := fmt.Sprintf("%s|%d", e.Purpose, e.Queue)
		byKey[k] = append(byKey[k], item{i: i, e: e})
	}
	var out []string
	for _, group := range byKey {
		for a := 0; a < len(group); a++ {
			for b := a + 1; b < len(group); b++ {
				if spansOverlap(group[a].e.Span, group[b].e.Span) {
					out = append(out, fmt.Sprintf("%s overlaps %s", group[a].e, group[b].e))
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

func spansOverlap(a, b Span) bool {
	return a.Lo < b.Hi && b.Lo < a.Hi
}

// RefLeafCheck walks the submissions leaf by leaf and reports:
//   - the covered leaf set per purpose (for equality against the reference),
//   - whether a leaf was covered by two different purposes (entanglement),
//   - whether a revoked leaf slipped through (inherited revocation).
func RefLeafCheck(ix *Index, sub Submission) (covered map[string]map[int64]bool, entangled []int64, revokedCovered []int64) {
	limit := ix.Scenario.IndexLimit
	covered = map[string]map[int64]bool{}
	byPurpose := map[int64]map[string]bool{}
	for _, e := range sub.Entries {
		lo, hi := clampSpan(e.Span, limit)
		for l := lo; l < hi; l++ {
			if covered[e.Purpose] == nil {
				covered[e.Purpose] = map[int64]bool{}
			}
			covered[e.Purpose][l] = true
			if byPurpose[l] == nil {
				byPurpose[l] = map[string]bool{}
			}
			byPurpose[l][e.Purpose] = true
			if ix.isRevoked(l) {
				revokedCovered = append(revokedCovered, l)
			}
		}
	}
	seenEnt := map[int64]bool{}
	for l, ps := range byPurpose {
		if len(ps) > 1 && !seenEnt[l] {
			entangled = append(entangled, l)
			seenEnt[l] = true
		}
	}
	sort.Slice(entangled, func(i, j int) bool { return entangled[i] < entangled[j] })
	sort.Slice(revokedCovered, func(i, j int) bool { return revokedCovered[i] < revokedCovered[j] })
	return covered, entangled, revokedCovered
}

// LeafSetOf expands aligned coverage spans into the leaf set they represent,
// used by tests to compare compressed output against the reference bitmap.
func LeafSetOf(spans []Span, limit int64) []bool {
	set := make([]bool, limit)
	for _, s := range spans {
		lo, hi := clampSpan(s, limit)
		for l := lo; l < hi; l++ {
			set[l] = true
		}
	}
	return set
}

// EqualLeafSets compares two leaf bitmaps and returns the first differing
// leaf, or -1 when equal.
func EqualLeafSets(a, b []bool) int64 {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		var av, bv bool
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av != bv {
			return int64(i)
		}
	}
	return -1
}
