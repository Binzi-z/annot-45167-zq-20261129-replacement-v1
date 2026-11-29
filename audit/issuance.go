package audit

import (
	"fmt"
	"sort"
)

// ValidateSubmission enforces the structural rules of a compressed
// issuance log:
//
//   - every span is non-empty and lies inside [0,IndexLimit);
//   - every span is an aligned binary covering segment, because only those
//     can be produced by merging complete adjacent entitled segments;
//   - no span mixes purposes or queue generations (each entry carries one
//     of each), and compression never merges across those boundaries.
//
// It returns a descriptive error for the first violation.
func ValidateSubmission(sub Submission, limit int64) error {
	for _, e := range sub.Entries {
		if !e.Span.Valid() {
			return fmt.Errorf("audit: entry %s is empty or negative", e)
		}
		if e.Span.Hi > limit {
			return fmt.Errorf("audit: entry %s exceeds index limit %d", e, limit)
		}
		if !e.Span.Aligned() {
			return fmt.Errorf("audit: entry %s is not an aligned binary segment", e)
		}
		if e.Purpose == "" {
			return fmt.Errorf("audit: entry %s has no purpose", e)
		}
	}
	return nil
}

// CompressLog builds a compressed issuance log from per-leaf entitlements.
// Entitlements are keyed by (purpose, queue); leaves of different purposes
// or queue generations are never merged even when adjacent and complete.
// Within one key, adjacent complete aligned segments are merged upward.
func CompressLog(entitled map[string][]bool, limit int64) Submission {
	keys := make([]string, 0, len(entitled))
	for k := range entitled {
		keys = append(keys, k)
	}
	type parsed struct {
		purpose string
		queue   uint64
		key     string
	}
	items := make([]parsed, 0, len(keys))
	for _, k := range keys {
		p := parsed{key: k}
		for i := 0; i < len(k); i++ {
			if k[i] == '|' {
				p.purpose = k[:i]
				fmt.Sscanf(k[i+1:], "%d", &p.queue)
				break
			}
		}
		items = append(items, p)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].purpose != items[j].purpose {
			return items[i].purpose < items[j].purpose
		}
		return items[i].queue < items[j].queue
	})

	sub := Submission{}
	for _, it := range items {
		bm := entitled[it.key]
		n := int64(len(bm))
		if n > limit {
			n = limit
		}
		for _, s := range MaximalCover(bm[:n], 0) {
			sub.Entries = append(sub.Entries, IssuanceEntry{Span: s, Purpose: it.purpose, Queue: it.queue})
		}
	}
	return sub
}

// EntitlementKey builds the map key used by CompressLog.
func EntitlementKey(purpose string, queue uint64) string {
	return fmt.Sprintf("%s|%d", purpose, queue)
}

// IncrementalRevoke reports the cost of applying one incremental revocation
// of a single leaf to a wide, sparse set of aligned segments: how many
// segment nodes the walk visits, and which ranges it had to re-split.
//
// The walk descends from the widest aligned segment containing the leaf.
// The visited count is the number of binary-tree nodes touched to isolate
// exactly the one leaf: the leaf itself plus every ancestor up to and
// including the containing segment. Splitting that segment to remove the
// revoked leaf yields at most log2(width) fresh aligned segments.
func IncrementalRevoke(segments []Span, leaf int64) RevokeCost {
	// Find the widest aligned segment containing the leaf.
	best := -1
	var bestSpan Span
	for i, s := range segments {
		if s.Lo <= leaf && leaf < s.Hi {
			if best < 0 || s.Len() > bestSpan.Len() {
				best = i
				bestSpan = s
			}
		}
	}
	if best < 0 {
		return RevokeCost{Leaf: leaf, Found: false}
	}
	// Ancestors from the leaf up to the segment root.
	visited := 0
	width := bestSpan.Len()
	for w := int64(1); w <= width; w <<= 1 {
		visited++
	}
	cost := RevokeCost{
		Leaf:        leaf,
		Found:       true,
		Segment:     bestSpan,
		Visited:     visited,
		Depth:       log2(width),
		SplitBefore: Decompose(bestSpan.Lo, leaf),
		SplitAfter:  Decompose(leaf+1, bestSpan.Hi),
		Total:       1,
	}
	for _, s := range cost.SplitBefore {
		cost.Total += int(s.Len())
	}
	for _, s := range cost.SplitAfter {
		cost.Total += int(s.Len())
	}
	return cost
}

// RevokeCost describes the work of one incremental revocation against a
// sparse segment set.
type RevokeCost struct {
	Leaf        int64  `json:"leaf"`
	Found       bool   `json:"found"`
	Segment     Span   `json:"segment"`
	Visited     int    `json:"visited_nodes"`
	Depth       int    `json:"depth"`
	SplitBefore []Span `json:"split_before"`
	SplitAfter  []Span `json:"split_after"`
	Total       int    `json:"total_leaves"`
}

func (c RevokeCost) String() string {
	if !c.Found {
		return fmt.Sprintf("leaf %d: no covering segment", c.Leaf)
	}
	return fmt.Sprintf("leaf %d in %s: visited=%d depth=%d split=%v+%v",
		c.Leaf, c.Segment, c.Visited, c.Depth, c.SplitBefore, c.SplitAfter)
}

// ApplyRevocation removes one leaf from a segment set and returns the
// resulting aligned segments. It is the structural counterpart of
// IncrementalRevoke: the output is the set of segments that survive.
func ApplyRevocation(segments []Span, leaf int64) []Span {
	out := make([]Span, 0, len(segments)+16)
	for _, s := range segments {
		if leaf < s.Lo || leaf >= s.Hi {
			out = append(out, s)
			continue
		}
		if leaf > s.Lo {
			out = append(out, Decompose(s.Lo, leaf)...)
		}
		if leaf+1 < s.Hi {
			out = append(out, Decompose(leaf+1, s.Hi)...)
		}
	}
	return Canonicalize(out)
}

func log2(n int64) int {
	d := 0
	for n > 1 {
		n >>= 1
		d++
	}
	return d
}
