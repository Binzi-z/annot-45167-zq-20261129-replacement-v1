package fixture

import (
	"fmt"
	"sort"
	"strings"
)

// Purpose names the intended use of a credential leaf. Different purposes at
// the same leaf index are distinct evidence and must never be pooled.
type Purpose string

const (
	PurposeLogin   Purpose = "login"
	PurposeRefresh Purpose = "refresh"
	PurposeDeleg   Purpose = "delegate"
)

// Known reports whether p is one of the recognized purposes.
func (p Purpose) Known() bool {
	switch p {
	case PurposeLogin, PurposeRefresh, PurposeDeleg:
		return true
	}
	return false
}

// QueueEra is the queue generation ("队列世代") a record belongs to.
type QueueEra uint64

// Tier is the "层级" of a record. Records are keyed by (Purpose, Queue) in
// addition to leaf index, so compression never unifies different purposes or
// queue generations.
type Tier struct {
	Purpose Purpose
	Queue   QueueEra
}

func (t Tier) String() string { return fmt.Sprintf("%s@q%d", t.Purpose, t.Queue) }

// KeyedSpan is one issued record: a covered range tagged with its tier, the
// signing era in which it was issued, and the site that signed it.
type KeyedSpan struct {
	Tier   Tier
	Span   Span
	Issued Era
	Site   string
}

// Entry is a leaf-level issued credential.
type Entry struct {
	Index  uint64
	Tier   Tier
	Era    Era
	Site   string
	Serial uint64
}

func (e Entry) String() string {
	return fmt.Sprintf("#%d %s era%d %s serial%d", e.Index, e.Tier, e.Era, e.Site, e.Serial)
}

// IssuanceLog holds the binary cover segments that were actually signed.
type IssuanceLog struct {
	Limit   uint64
	Spans   []KeyedSpan
	Entries []Entry // filled by MaterializeEntries
}

// CoverSegment is one compressed record in the issuing log.
type CoverSegment struct {
	Tier  Tier
	Era   Era
	Site  string
	Nodes []Dyadic
}

// CoverSegments expands every issued span into binary cover segments, one
// segment per produced node.
func (l IssuanceLog) CoverSegments() []CoverSegment {
	var out []CoverSegment
	for _, ks := range l.Spans {
		for _, d := range Cover(ks.Span, l.Limit) {
			out = append(out, CoverSegment{Tier: ks.Tier, Era: ks.Issued, Site: ks.Site, Nodes: []Dyadic{d}})
		}
	}
	return out
}

// Compact merges each tier independently. It returns one CoverSegment per
// tier, with the canonical complete-sibling compression applied. Adjacent
// segments of different tiers are deliberately left separate even when their
// leaf index ranges are identical or overlapping.
func (l IssuanceLog) Compact() []CoverSegment {
	byTier := make(map[Tier][]Dyadic)
	var order []Tier
	for _, ks := range l.Spans {
		if _, ok := byTier[ks.Tier]; !ok {
			order = append(order, ks.Tier)
		}
		byTier[ks.Tier] = append(byTier[ks.Tier], Cover(ks.Span, l.Limit)...)
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].Purpose != order[j].Purpose {
			return order[i].Purpose < order[j].Purpose
		}
		return order[i].Queue < order[j].Queue
	})
	var out []CoverSegment
	for _, tier := range order {
		out = append(out, CoverSegment{Tier: tier, Nodes: mergeComplete(byTier[tier])})
	}
	return out
}

// IssuedSet is the union of all leaf indices covered by a tier.
func (l IssuanceLog) IssuedSet(tier Tier) SpanSet {
	var spans []Span
	for _, ks := range l.Spans {
		if ks.Tier == tier {
			spans = append(spans, ks.Span)
		}
	}
	return NewSpanSet(spans...)
}

// Tiers returns the distinct tiers present in the log, sorted deterministically.
func (l IssuanceLog) Tiers() []Tier {
	seen := make(map[Tier]bool)
	var out []Tier
	for _, ks := range l.Spans {
		if !seen[ks.Tier] {
			seen[ks.Tier] = true
			out = append(out, ks.Tier)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Purpose != out[j].Purpose {
			return out[i].Purpose < out[j].Purpose
		}
		return out[i].Queue < out[j].Queue
	})
	return out
}

// LimitSet is [0, Limit).
func (l IssuanceLog) LimitSet() SpanSet {
	if l.Limit == 0 {
		return SpanSet{}
	}
	return NewSpanSet(Span{Lo: 0, Hi: l.Limit})
}

// Validate checks the issuance log invariants.
func (l IssuanceLog) Validate() error {
	if l.Limit == 0 {
		return fmt.Errorf("issuance: zero limit")
	}
	for i, ks := range l.Spans {
		if !ks.Tier.Purpose.Known() {
			return fmt.Errorf("issuance span %d: unknown purpose %q", i, ks.Tier.Purpose)
		}
		if !ks.Span.Valid() || ks.Span.Hi > l.Limit {
			return fmt.Errorf("issuance span %d: %s outside limit %d", i, ks.Span, l.Limit)
		}
		if ks.Site == "" {
			return fmt.Errorf("issuance span %d: empty site", i)
		}
	}
	return nil
}

// formatDyadic renders dyadic nodes deterministically.
func formatDyadic(ds []Dyadic) string {
	parts := make([]string, len(ds))
	for i, d := range ds {
		parts[i] = fmt.Sprintf("L%d@%d", d.Level, d.Base)
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func formatTiers(ts []Tier) string {
	parts := make([]string, len(ts))
	for i, t := range ts {
		parts[i] = t.String()
	}
	return "{" + strings.Join(parts, ",") + "}"
}
