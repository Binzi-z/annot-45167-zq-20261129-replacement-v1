package fixture

import (
	"fmt"
	"sort"
)

// Revocation records the cancellation of a range at a site. Revocation ranges
// are expressed in ORIGINAL leaf ordinals ("另一站记录撤销时引用的是原始叶序号"),
// even when the revoking site only holds compressed range credentials. The
// ordinal is mapped to its (purpose, queue) tiers at audit time.
type Revocation struct {
	Site     string
	Era      Era
	Spans    []Span
	Purposes []Purpose  // empty means every purpose
	Queues   []QueueEra // empty means every queue generation
	Note     string
}

// Validate checks one revocation.
func (r Revocation) Validate(limit uint64) error {
	if r.Site == "" {
		return fmt.Errorf("empty site")
	}
	if len(r.Spans) == 0 {
		return fmt.Errorf("no spans")
	}
	for _, sp := range r.Spans {
		if !sp.Valid() || sp.Hi > limit {
			return fmt.Errorf("span %s outside limit %d", sp, limit)
		}
	}
	for _, p := range r.Purposes {
		if !p.Known() {
			return fmt.Errorf("unknown purpose %q", p)
		}
	}
	return nil
}

// Covers reports whether this revocation's scope includes the tier and ordinal.
func (r Revocation) Covers(tier Tier, idx uint64) bool {
	if !inPurpose(r.Purposes, tier.Purpose) || !inQueue(r.Queues, tier.Queue) {
		return false
	}
	return r.ordinalHit(idx)
}

// SpanSet returns the normalized ordinal range of the revocation.
func (r Revocation) SpanSet() SpanSet { return NewSpanSet(r.Spans...) }

// ordinalHit reports whether idx is inside any revocation span.
func (r Revocation) ordinalHit(idx uint64) bool {
	for _, sp := range r.Spans {
		if sp.Contains(idx) {
			return true
		}
	}
	return false
}

func inPurpose(ps []Purpose, p Purpose) bool {
	if len(ps) == 0 {
		return true
	}
	for _, x := range ps {
		if x == p {
			return true
		}
	}
	return false
}

func inQueue(qs []QueueEra, q QueueEra) bool {
	if len(qs) == 0 {
		return true
	}
	for _, x := range qs {
		if x == q {
			return true
		}
	}
	return false
}

// ConsumedVersion pins the exact credential version a terminal consumed while
// offline. The post-offline confirmation must bind this version, not a later
// reissue at the same ordinal.
type ConsumedVersion struct {
	Key    EntryKey
	Era    Era
	Site   string
	Serial uint64
	Hash   [32]byte
}

// SessionCredential is one item of the simulated short-lived batch handed to a
// terminal.
type SessionCredential struct {
	Key      EntryKey
	Span     Span
	Site     string
	Era      Era
	Serial   uint64
	Version  ConsumedVersion
	Accepted bool // the offline terminal accepted it
}

// Confirmation is the synthesized post-offline confirmation uploaded by the
// terminal. It binds the versions that were actually consumed offline.
type Confirmation struct {
	Terminal  string
	UploadEra Era
	Bindings  []ConsumedVersion
}

// VerifyBinding checks that a confirmation binds the earlier consumed versions
// and not reissued ones. A binding for a key that was never consumed, or one
// that disagrees on era/site/serial/hash, is an error.
func (c Confirmation) VerifyBinding(consumed []ConsumedVersion) []BindingError {
	byKey := make(map[EntryKey]ConsumedVersion, len(consumed))
	for _, v := range consumed {
		byKey[v.Key] = v
	}
	var errs []BindingError
	for _, b := range c.Bindings {
		want, ok := byKey[b.Key]
		if !ok {
			errs = append(errs, BindingError{Key: b.Key, Reason: "no offline consumption recorded"})
			continue
		}
		switch {
		case b.Era != want.Era:
			errs = append(errs, BindingError{Key: b.Key, Reason: fmt.Sprintf("era %d != consumed %d", b.Era, want.Era)})
		case b.Site != want.Site:
			errs = append(errs, BindingError{Key: b.Key, Reason: fmt.Sprintf("site %s != consumed %s", b.Site, want.Site)})
		case b.Serial != want.Serial:
			errs = append(errs, BindingError{Key: b.Key, Reason: fmt.Sprintf("serial %d != consumed %d", b.Serial, want.Serial)})
		case b.Hash != want.Hash:
			errs = append(errs, BindingError{Key: b.Key, Reason: "version hash mismatch"})
		}
	}
	return errs
}

// BindingError reports a mismatched confirmation binding.
type BindingError struct {
	Key    EntryKey
	Reason string
}

func (e BindingError) String() string { return fmt.Sprintf("%s: %s", e.Key, e.Reason) }

// BindingsSorted returns deterministic ordering for reports.
func (c Confirmation) BindingsSorted() []ConsumedVersion {
	out := append([]ConsumedVersion(nil), c.Bindings...)
	sort.Slice(out, func(i, j int) bool { return out[i].Key.Less(out[j].Key) })
	return out
}
