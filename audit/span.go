package audit

import (
	"fmt"
	"sort"
)

// Span is a half-open leaf range [Lo,Hi). Leaf numbers are the original,
// never-renumbered positions used by the issuance log and by revocation
// records; compression only ever replaces a set of leaves by an aligned
// binary covering segment, it never changes a leaf number.
type Span struct {
	Lo int64 `json:"lo"`
	Hi int64 `json:"hi"`
}

// Len returns the number of leaves in the span.
func (s Span) Len() int64 { return s.Hi - s.Lo }

// Empty reports whether the span contains no leaves.
func (s Span) Empty() bool { return s.Hi <= s.Lo }

// Valid reports whether the span is non-empty and non-negative.
func (s Span) Valid() bool { return s.Lo >= 0 && s.Hi > s.Lo }

func (s Span) String() string { return fmt.Sprintf("[%d,%d)", s.Lo, s.Hi) }

// IsPow2 reports whether n is a positive power of two.
func IsPow2(n int64) bool { return n > 0 && n&(n-1) == 0 }

// Aligned reports whether s is a binary covering segment: its length is a
// power of two and its start is a multiple of that length. Only aligned
// segments can be stored in the compressed issuance log.
func (s Span) Aligned() bool {
	n := s.Len()
	return n > 0 && IsPow2(n) && s.Lo%n == 0
}

// Decompose splits [lo,hi) into the canonical minimal list of aligned
// binary covering segments. This is the representation used for "unproven"
// ranges, which are arbitrary gaps and therefore may need several segments.
func Decompose(lo, hi int64) []Span {
	if hi <= lo {
		return nil
	}
	out := make([]Span, 0, 64)
	for lo < hi {
		var size int64
		if lo == 0 {
			size = 1
			for size<<1 <= hi-lo {
				size <<= 1
			}
		} else {
			size = lo & -lo // largest power of two dividing lo
			for size > hi-lo {
				size >>= 1
			}
		}
		out = append(out, Span{Lo: lo, Hi: lo + size})
		lo += size
	}
	return out
}

// MaximalCover converts a per-leaf entitlement bitmap into the minimal list
// of aligned segments covering exactly the entitled leaves. Adjacent
// entitled leaves are merged upward only while the merged range is a legal
// aligned binary segment; this is the compression rule. The base parameter
// is the leaf number of bitmap[0].
func MaximalCover(entitled []bool, base int64) []Span {
	n := int64(len(entitled))
	if n == 0 {
		return nil
	}
	pref := make([]int64, n+1)
	for i := int64(0); i < n; i++ {
		pref[i+1] = pref[i]
		if entitled[i] {
			pref[i+1]++
		}
	}
	allTrue := func(a, b int64) bool { return pref[b]-pref[a] == b-a }

	out := make([]Span, 0, 16)
	for i := int64(0); i < n; {
		if !entitled[i] {
			i++
			continue
		}
		size := int64(1)
		for i%(size<<1) == 0 && i+(size<<1) <= n && allTrue(i, i+(size<<1)) {
			size <<= 1
		}
		out = append(out, Span{Lo: base + i, Hi: base + i + size})
		i += size
	}
	return out
}

// Normalize sorts spans and merges overlapping or adjacent ones into a plain
// set union. The result is NOT necessarily aligned; use Canonicalize when the
// output must remain a set of legal binary covering segments.
func Normalize(spans []Span) []Span {
	cp := make([]Span, 0, len(spans))
	for _, s := range spans {
		if s.Valid() {
			cp = append(cp, s)
		}
	}
	if len(cp) == 0 {
		return nil
	}
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].Lo != cp[j].Lo {
			return cp[i].Lo < cp[j].Lo
		}
		return cp[i].Hi < cp[j].Hi
	})
	out := []Span{cp[0]}
	for _, s := range cp[1:] {
		last := &out[len(out)-1]
		if s.Lo <= last.Hi {
			if s.Hi > last.Hi {
				last.Hi = s.Hi
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// Complement returns the gaps of [lo,hi) not covered by spans, decomposed
// into aligned binary segments. covered may be overlapping and unsorted.
func Complement(lo, hi int64, covered []Span) []Span {
	if hi <= lo {
		return nil
	}
	cur := lo
	out := make([]Span, 0, 8)
	for _, c := range Normalize(covered) {
		if c.Hi <= cur {
			continue
		}
		if c.Lo >= hi {
			break
		}
		if c.Lo > cur {
			out = append(out, Decompose(cur, min64(c.Lo, hi))...)
		}
		if c.Hi > cur {
			cur = c.Hi
		}
		if cur >= hi {
			break
		}
	}
	if cur < hi {
		out = append(out, Decompose(cur, hi)...)
	}
	return out
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// Canonicalize is the alignment-preserving set union: it returns the unique
// minimal list of aligned binary covering segments representing exactly the
// same leaf set as the input. Overlapping and adjacent segments are unioned
// into contiguous runs, and each run is decomposed into its canonical
// maximal dyadic pieces. Because Normalize leaves real gaps between runs, no
// merge can cross a run boundary, so this is exactly the maximal cover.
func Canonicalize(spans []Span) []Span {
	runs := Normalize(spans)
	if len(runs) == 0 {
		return nil
	}
	out := make([]Span, 0, len(runs)*2)
	for _, r := range runs {
		out = append(out, Decompose(r.Lo, r.Hi)...)
	}
	return out
}
