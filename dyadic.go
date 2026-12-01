package fixture

import (
	"math/bits"
	"sort"
)

// Dyadic is a node of the aligned binary index tree. Level 0 nodes hold a
// single leaf; a node at level l covers [Base, Base+2^l). Base is always
// aligned to 2^l.
type Dyadic struct {
	Base  uint64
	Level uint8
}

// Size returns the number of leaves covered by the node.
func (d Dyadic) Size() uint64 { return uint64(1) << d.Level }

// Span returns the node's interval.
func (d Dyadic) Span() Span { return Span{Lo: d.Base, Hi: d.Base + d.Size()} }

// maxLevel keeps 1<<Level within uint64.
const maxLevel = 62

// Cover returns the minimal aligned part of [0, limit) covering sp as a set of
// dyadic nodes, left to right. This is the representation used by the issuing
// log ("二叉覆盖段"): any range record expands into at most two nodes per bit of
// the index space.
func Cover(sp Span, limit uint64) []Dyadic {
	lo, hi := sp.Lo, sp.Hi
	if hi > limit {
		hi = limit
	}
	if lo >= hi {
		return nil
	}
	var out []Dyadic
	for lo < hi {
		maxByLen := bits.Len64(hi-lo) - 1
		align := maxLevel
		if lo != 0 {
			align = bits.TrailingZeros64(lo)
		}
		level := maxByLen
		if align < level {
			level = align
		}
		if level > maxLevel {
			level = maxLevel
		}
		out = append(out, Dyadic{Base: lo, Level: uint8(level)})
		lo += uint64(1) << level
	}
	return out
}

// CoverCanonical decomposes sp into the canonical maximal aligned dyadic nodes
// (the usual segment-tree decomposition: largest nodes first, left to right).
// It is implemented as Cover followed by complete-sibling merging, which also
// keeps it correct for ranges above 2^62 where a single root would overflow.
func CoverCanonical(sp Span) []Dyadic {
	return mergeComplete(Cover(sp, sp.Hi))
}

func sortDyadic(ds []Dyadic) {
	sort.Slice(ds, func(i, j int) bool {
		if ds[i].Base != ds[j].Base {
			return ds[i].Base < ds[j].Base
		}
		return ds[i].Level < ds[j].Level
	})
}

// mergeAdjacent aligns two equal-sized siblings into their parent.
func mergeAdjacent(a, b Dyadic) (Dyadic, bool) {
	if a.Level != b.Level || a.Level >= maxLevel {
		return Dyadic{}, false
	}
	size := a.Size()
	lo, hi := a, b
	if hi.Base < lo.Base {
		lo, hi = hi, lo
	}
	if hi.Base != lo.Base+size || lo.Base&size != 0 {
		return Dyadic{}, false
	}
	return Dyadic{Base: lo.Base, Level: a.Level + 1}, true
}

// mergeComplete repeatedly merges complete aligned sibling pairs. This is the
// "压缩可合并完整的相邻有权段" step: only a complete pair of children may
// collapse into a parent, and merging never bridges a gap.
func mergeComplete(in []Dyadic) []Dyadic {
	if len(in) == 0 {
		return nil
	}
	cur := append([]Dyadic(nil), in...)
	sortDyadic(cur)
	for {
		merged := false
		out := make([]Dyadic, 0, len(cur))
		for i := 0; i < len(cur); i++ {
			if i+1 < len(cur) {
				if p, ok := mergeAdjacent(cur[i], cur[i+1]); ok {
					out = append(out, p)
					i++
					merged = true
					continue
				}
			}
			out = append(out, cur[i])
		}
		sortDyadic(out)
		cur = out
		if !merged {
			return cur
		}
	}
}

// DyadicSet reports the union of leaf coverage of a set of dyadic nodes.
func DyadicSet(ds []Dyadic, limit uint64) SpanSet {
	var spans []Span
	for _, d := range ds {
		sp := d.Span()
		if sp.Lo >= limit {
			continue
		}
		if sp.Hi > limit {
			sp.Hi = limit
		}
		if sp.Valid() {
			spans = append(spans, sp)
		}
	}
	return NewSpanSet(spans...)
}
