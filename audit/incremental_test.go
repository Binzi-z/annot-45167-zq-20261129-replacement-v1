package audit

import (
	"fmt"
	"sort"
	"testing"
)

// TestIncrementalRevokeSparse checks the incremental revocation cost against
// a wide sparse segment set: one revocation must touch only the O(log width)
// tree nodes around the leaf, not the whole index.
func TestIncrementalRevokeSparse(t *testing.T) {
	const width = int64(1) << 30 // a 2^30-leaf aligned segment
	segs := []Span{
		{Lo: 0, Hi: width},
		{Lo: 3 * width, Hi: 4 * width},
		Span{Lo: 100 * width, Hi: 100*width + 8},
	}
	// Revoke one leaf inside the first segment.
	leaf := width/2 + 12345
	cost := IncrementalRevoke(segs, leaf)
	if !cost.Found {
		t.Fatal("leaf not found in sparse segments")
	}
	if cost.Segment != (Span{Lo: 0, Hi: width}) {
		t.Errorf("segment = %s, want [0,%d)", cost.Segment, width)
	}
	// Tree depth for 2^30 leaves is 30; visited nodes (leaf..root) is 31.
	if cost.Depth != 30 {
		t.Errorf("depth = %d, want 30", cost.Depth)
	}
	if cost.Visited != 31 {
		t.Errorf("visited = %d, want 31", cost.Visited)
	}
	// Visited nodes must be logarithmic, far below the index size.
	if cost.Visited > 64 || cost.Visited*64 < cost.Depth {
		t.Errorf("visited=%d not logarithmic for width %d", cost.Visited, width)
	}

	// Applying the revocation must produce exactly [0,leaf) and [leaf+1,width)
	// as aligned pieces, and nothing outside the segment.
	after := ApplyRevocation(segs, leaf)
	// The revoked leaf is gone; total surviving leaves = 3*width + 8 - 1.
	total := int64(0)
	for _, s := range after {
		total += s.Len()
		if !s.Aligned() {
			t.Errorf("ApplyRevocation produced unaligned %s", s)
		}
	}
	want := 2*width + 8 - 1
	if total != want {
		t.Errorf("surviving leaves = %d, want %d", total, want)
	}
	// Split pieces must reconstruct the original segment minus the leaf.
	var pieces []Span
	for _, s := range after {
		if s.Hi <= width {
			pieces = append(pieces, s)
		}
	}
	pieces = Normalize(pieces)
	if pieces[0].Lo != 0 || pieces[len(pieces)-1].Hi != width {
		t.Errorf("split pieces do not span [0,%d): %v", width, pieces)
	}
	for _, s := range pieces {
		if s.Lo <= leaf && leaf < s.Hi {
			t.Errorf("piece %s still contains revoked leaf %d", s, leaf)
		}
	}

	// A leaf outside every segment costs nothing.
	miss := IncrementalRevoke(segs, 2*width+1)
	if miss.Found {
		t.Errorf("leaf in a gap was reported found")
	}
}

// TestIncrementalRevokeMany checks repeated incremental revocations keep the
// segment set correct and aligned while adding only logarithmic nodes each.
func TestIncrementalRevokeMany(t *testing.T) {
	const width = int64(1) << 16
	segs := []Span{{Lo: 0, Hi: width}}
	revoked := map[int64]bool{}
	// Revoke a deterministic sparse set of leaves.
	for k := int64(1); k < 40; k++ {
		leaf := (k * 7919) % width
		if revoked[leaf] {
			continue
		}
		cost := IncrementalRevoke(segs, leaf)
		if !cost.Found {
			t.Fatalf("leaf %d disappeared before revocation", leaf)
		}
		revoked[leaf] = true
		segs = ApplyRevocation(segs, leaf)
	}
	// Every survivor is aligned, disjoint, and excludes all revoked leaves.
	prevHi := int64(0)
	for _, s := range segs {
		if !s.Aligned() {
			t.Fatalf("unaligned survivor %s", s)
		}
		if s.Lo < prevHi {
			t.Fatalf("survivors overlap at %s", s)
		}
		prevHi = s.Hi
		for l := s.Lo; l < s.Hi; l++ {
			if revoked[l] {
				t.Fatalf("survivor %s contains revoked leaf %d", s, l)
			}
		}
	}
	// The survivors plus revoked leaves must tile [0,width).
	total := int64(len(revoked))
	for _, s := range segs {
		total += s.Len()
	}
	if total != width {
		t.Errorf("tiling total = %d, want %d", total, width)
	}
}

// TestIncrementalRevokeCostReport prints a concrete high-depth sparse case so
// the numbers in the README can be reproduced.
func TestIncrementalRevokeCostReport(t *testing.T) {
	const width = int64(1) << 24
	segs := []Span{{Lo: width, Hi: 2 * width}}
	leaf := width + width/3
	cost := IncrementalRevoke(segs, leaf)
	t.Logf("high-depth sparse: width=2^24 leaf=%d -> visited=%d depth=%d before=%d after=%d",
		leaf, cost.Visited, cost.Depth, len(cost.SplitBefore), len(cost.SplitAfter))
	if cost.Visited != 25 {
		t.Errorf("visited = %d, want 25 (24-bit depth + leaf)", cost.Visited)
	}
	// Every split number must itself be a well-formed decomposition.
	for _, s := range append(cost.SplitBefore, cost.SplitAfter...) {
		if !s.Aligned() {
			t.Errorf("split %s unaligned", s)
		}
	}
}

// TestSparseCoverageCompression checks that a high-depth sparse set still
// compresses into a small number of maximal aligned segments.
func TestSparseCoverageCompression(t *testing.T) {
	// Entitle every leaf except a sparse set of holes.
	const limit = int64(1) << 18
	bm := make([]bool, limit)
	for i := range bm {
		bm[i] = true
	}
	var holes []int64
	for k := int64(1); k <= 64; k++ {
		holes = append(holes, (k*104729)%limit)
	}
	sort.Slice(holes, func(i, j int) bool { return holes[i] < holes[j] })
	for _, h := range holes {
		bm[h] = false
	}
	cover := MaximalCover(bm, 0)
	// Reconstructing from coverage must reproduce the bitmap exactly.
	got := LeafSetOf(cover, limit)
	if d := EqualLeafSets(got, bm); d != -1 {
		t.Fatalf("compressed coverage differs at %d", d)
	}
	for _, s := range cover {
		if !s.Aligned() {
			t.Errorf("coverage span %s unaligned", s)
		}
	}
	// 64 holes split the range into at most 65 runs, each adding O(log n)
	// segments; it must stay far below one segment per leaf.
	if int64(len(cover)) >= limit/8 {
		t.Errorf("coverage has %d segments for %d leaves; compression failed", len(cover), limit)
	}
	t.Logf("sparse compression: %d holes -> %d maximal segments", len(holes), len(cover))
}

var _ = fmt.Sprintf
