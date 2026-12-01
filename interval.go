package fixture

import (
	"fmt"
	"sort"
	"strings"
)

// Span is a half-open interval [Lo, Hi) over credential leaf indices.
type Span struct {
	Lo uint64
	Hi uint64
}

// NewSpan returns a new span. The empty span is represented by Hi <= Lo.
func NewSpan(lo, hi uint64) Span { return Span{Lo: lo, Hi: hi} }

// Valid reports whether the span contains at least one index.
func (s Span) Valid() bool { return s.Hi > s.Lo }

// Len returns the number of indices in the span.
func (s Span) Len() uint64 {
	if s.Hi <= s.Lo {
		return 0
	}
	return s.Hi - s.Lo
}

// Contains reports whether x is inside the span.
func (s Span) Contains(x uint64) bool { return x >= s.Lo && x < s.Hi }

func (s Span) String() string { return fmt.Sprintf("[%d,%d)", s.Lo, s.Hi) }

// SpanSet is a normalized set of half-open spans: sorted, non-overlapping and
// with adjacent spans coalesced. An empty SpanSet is the zero value.
type SpanSet struct {
	spans []Span
}

// NewSpanSet normalizes the supplied spans into a SpanSet.
func NewSpanSet(spans ...Span) SpanSet {
	cp := make([]Span, 0, len(spans))
	for _, s := range spans {
		if s.Valid() {
			cp = append(cp, s)
		}
	}
	return SpanSet{spans: normalizeSpans(cp)}
}

// Add returns a new SpanSet containing the existing spans plus one more.
func (s SpanSet) Add(sp Span) SpanSet {
	if !sp.Valid() {
		return s
	}
	all := make([]Span, 0, len(s.spans)+1)
	all = append(all, s.spans...)
	all = append(all, sp)
	return SpanSet{spans: normalizeSpans(all)}
}

func normalizeSpans(in []Span) []Span {
	if len(in) == 0 {
		return nil
	}
	cp := make([]Span, 0, len(in))
	for _, s := range in {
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
	out := cp[:1]
	for _, s := range cp[1:] {
		last := &out[len(out)-1]
		if s.Lo <= last.Hi { // touching or overlapping
			if s.Hi > last.Hi {
				last.Hi = s.Hi
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// Spans returns a copy of the normalized spans.
func (s SpanSet) Spans() []Span {
	if len(s.spans) == 0 {
		return nil
	}
	out := make([]Span, len(s.spans))
	copy(out, s.spans)
	return out
}

// Empty reports whether the set has no indices.
func (s SpanSet) Empty() bool { return len(s.spans) == 0 }

// Len returns the cardinality of the set.
func (s SpanSet) Len() uint64 {
	var n uint64
	for _, sp := range s.spans {
		n += sp.Len()
	}
	return n
}

// Contains reports whether x belongs to the set.
func (s SpanSet) Contains(x uint64) bool {
	i := sort.Search(len(s.spans), func(i int) bool { return s.spans[i].Hi > x })
	return i < len(s.spans) && s.spans[i].Lo <= x
}

// Union returns the union of two sets.
func (s SpanSet) Union(o SpanSet) SpanSet {
	all := make([]Span, 0, len(s.spans)+len(o.spans))
	all = append(all, s.spans...)
	all = append(all, o.spans...)
	return SpanSet{spans: normalizeSpans(all)}
}

// Intersect returns the intersection of two sets.
func (s SpanSet) Intersect(o SpanSet) SpanSet {
	var out []Span
	i, j := 0, 0
	for i < len(s.spans) && j < len(o.spans) {
		a, b := s.spans[i], o.spans[j]
		lo := a.Lo
		if b.Lo > lo {
			lo = b.Lo
		}
		hi := a.Hi
		if b.Hi < hi {
			hi = b.Hi
		}
		if lo < hi {
			out = append(out, Span{Lo: lo, Hi: hi})
		}
		if a.Hi < b.Hi {
			i++
		} else {
			j++
		}
	}
	return SpanSet{spans: normalizeSpans(out)}
}

// Subtract returns the elements of s that are not in o.
func (s SpanSet) Subtract(o SpanSet) SpanSet {
	if len(o.spans) == 0 {
		return s
	}
	var out []Span
	for _, a := range s.spans {
		cur := a
		for _, b := range o.spans {
			if b.Hi <= cur.Lo {
				continue
			}
			if b.Lo >= cur.Hi {
				break
			}
			if b.Lo > cur.Lo {
				out = append(out, Span{Lo: cur.Lo, Hi: b.Lo})
			}
			if b.Hi >= cur.Hi {
				cur = Span{Lo: cur.Hi, Hi: cur.Hi}
				break
			}
			cur.Lo = b.Hi
		}
		if cur.Valid() {
			out = append(out, cur)
		}
	}
	return SpanSet{spans: normalizeSpans(out)}
}

// Equal reports whether two sets contain exactly the same indices.
func (s SpanSet) Equal(o SpanSet) bool {
	if len(s.spans) != len(o.spans) {
		return false
	}
	for i := range s.spans {
		if s.spans[i] != o.spans[i] {
			return false
		}
	}
	return true
}

func (s SpanSet) String() string {
	parts := make([]string, len(s.spans))
	for i, sp := range s.spans {
		parts[i] = sp.String()
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// Indices expands a small set into its sorted indices. Callers must bound the
// cardinality themselves.
func (s SpanSet) Indices() []uint64 {
	out := make([]uint64, 0, s.Len())
	for _, sp := range s.spans {
		for i := sp.Lo; i < sp.Hi; i++ {
			out = append(out, i)
		}
	}
	return out
}
