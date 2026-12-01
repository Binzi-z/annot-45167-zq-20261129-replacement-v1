package fixture

import (
	"fmt"
	"math/bits"
)

// SparseTree is a lazily materialized segment tree over an arbitrarily large
// ordinal universe. It stores only nodes touched by revocations, so a sparse
// revocation at high depth costs O(depth) nodes rather than O(range).
type SparseTree struct {
	Limit     uint64
	rootLevel uint8
	full      map[Dyadic]bool
	visited   []Dyadic
	seen      map[Dyadic]bool
}

// NewSparseTree creates a tree rooted at the power-of-two node that contains
// [0, limit). One extra level is allowed when the limit is not itself a power
// of two, so the root interval still covers every ordinal.
func NewSparseTree(limit uint64) (*SparseTree, error) {
	if limit == 0 {
		return nil, fmt.Errorf("sparse: zero limit")
	}
	if limit > maxUniverse {
		return nil, fmt.Errorf("sparse: limit %d exceeds supported universe %d", limit, uint64(maxUniverse))
	}
	lvl := bits.Len64(limit - 1) // smallest l with 2^l >= limit
	if lvl > maxLevel {
		lvl = maxLevel
	}
	return &SparseTree{
		Limit:     limit,
		rootLevel: uint8(lvl),
		full:      make(map[Dyadic]bool),
		seen:      make(map[Dyadic]bool),
	}, nil
}

// SparseUpdate reports the cost of one incremental revocation.
type SparseUpdate struct {
	Ordinals      SpanSet
	Canonical     []Dyadic
	Visited       []Dyadic
	NodesAccessed int
}

// Revoke applies one range revocation incrementally and reports the visited
// nodes. A node whose whole interval lies in the revocation is marked full and
// its subtree is never materialized.
func (t *SparseTree) Revoke(sp Span) SparseUpdate {
	up := SparseUpdate{Ordinals: NewSpanSet(sp)}
	if !sp.Valid() {
		return up
	}
	lo, hi := sp.Lo, sp.Hi
	if lo >= t.Limit {
		return up
	}
	if hi > t.Limit {
		hi = t.Limit
	}
	up.Ordinals = NewSpanSet(Span{Lo: lo, Hi: hi})
	up.Canonical = CoverCanonical(up.Ordinals.Spans()[0])
	t.visited = t.visited[:0]
	t.seen = make(map[Dyadic]bool)
	t.update(0, t.rootLevel, lo, hi)
	up.Visited = append([]Dyadic(nil), t.visited...)
	// Report distinct visited nodes (a node may be reached twice on the
	// boundary path only when a subtree is already full).
	up.NodesAccessed = len(t.seen)
	return up
}

func (t *SparseTree) update(base uint64, level uint8, qlo, qhi uint64) {
	node := Dyadic{Base: base, Level: level}
	size := uint64(1) << level
	hi := base + size
	if qhi <= base || qlo >= hi {
		return
	}
	t.visited = append(t.visited, node)
	if t.seen[node] {
		return
	}
	t.seen[node] = true
	if qlo <= base && hi <= qhi {
		// The whole node lies inside the revocation: mark it and never
		// materialize its children.
		t.full[node] = true
		return
	}
	if level == 0 {
		t.full[node] = true
		return
	}
	half := size >> 1
	t.update(base, level-1, qlo, qhi)
	t.update(base+half, level-1, qlo, qhi)
}

// Revoked returns the union of the revoked ordinals.
func (t *SparseTree) Revoked() SpanSet {
	var spans []Span
	for d := range t.full {
		sp := d.Span()
		if sp.Lo >= t.Limit {
			continue
		}
		if sp.Hi > t.Limit {
			sp.Hi = t.Limit
		}
		spans = append(spans, sp)
	}
	return NewSpanSet(spans...)
}

// NodeCount returns the number of materialized (touched) nodes.
func (t *SparseTree) NodeCount() int { return len(t.full) }

// SparseReport summarizes sparse-revocation costs for a deep sparse world.
type SparseReport struct {
	Limit        uint64
	RootLevel    uint8
	Updates      []SparseUpdate
	Revoked      SpanSet
	Materialized int
}

// AuditSparse applies every revocation incrementally to a fresh sparse tree and
// reports the nodes accessed and canonical range of each update. Only in-effect
// revocations (era <= AuditEra) are applied, matching the audit semantics.
func AuditSparse(w *World) (*SparseReport, error) {
	tree, err := NewSparseTree(w.Limit)
	if err != nil {
		return nil, err
	}
	rep := &SparseReport{Limit: w.Limit, RootLevel: tree.rootLevel}
	for _, r := range w.Revocations {
		if r.Era > w.AuditEra {
			continue
		}
		sp := r.SpanSet().Intersect(NewSpanSet(Span{Lo: 0, Hi: w.Limit}))
		// One revocation object may carry multiple disjoint spans; report one
		// incremental update per span so the node cost is attributable.
		for _, one := range sp.Spans() {
			rep.Updates = append(rep.Updates, tree.Revoke(one))
		}
	}
	rep.Revoked = tree.Revoked()
	rep.Materialized = tree.NodeCount()
	return rep, nil
}
