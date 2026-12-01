package fixture

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sort"
)

// maxMaterialize bounds full leaf expansion. The range-level audit works for
// arbitrarily deep sparse universes; only small fixtures are expanded version by
// version for the reference check and Merkle witnesses.
const maxMaterialize = 1 << 20

// stableSerial derives a reproducible synthetic serial number for a credential.
func stableSerial(key EntryKey, era Era, site string) uint64 {
	h := sha256.New()
	h.Write([]byte("credential-serial-v1"))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], key.Index)
	h.Write(buf[:])
	writeString(h, string(key.Purpose))
	binary.BigEndian.PutUint64(buf[:], uint64(key.Queue))
	h.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], uint64(era))
	h.Write(buf[:])
	writeString(h, site)
	sum := h.Sum(nil)
	v := binary.BigEndian.Uint64(sum[:8]) & 0x7fffffffffffffff
	if v == 0 {
		v = 1
	}
	return v
}

type spanRef struct {
	Span   Span
	Issued Era
	Site   string
}

// spansByTier indexes clamped issued spans per tier for lookup.
func (l IssuanceLog) spansByTier() map[Tier][]spanRef {
	out := make(map[Tier][]spanRef)
	for _, ks := range l.Spans {
		sp := clampSpan(ks.Span, l.Limit)
		if !sp.Valid() {
			continue
		}
		out[ks.Tier] = append(out[ks.Tier], spanRef{Span: sp, Issued: ks.Issued, Site: ks.Site})
	}
	return out
}

// checkTierConsistency rejects ambiguous same-era overlap: two spans of the same
// tier that overlap inside one signing era but come from different sites would
// let a slot resolve to two versions with no deterministic winner. A later-era
// reissue is legitimate and resolved by era precedence.
func (l IssuanceLog) checkTierConsistency() error {
	byTier := l.spansByTier()
	for _, tier := range l.Tiers() {
		refs := byTier[tier]
		sort.Slice(refs, func(i, j int) bool {
			if refs[i].Span.Lo != refs[j].Span.Lo {
				return refs[i].Span.Lo < refs[j].Span.Lo
			}
			return refs[i].Span.Hi < refs[j].Span.Hi
		})
		for i := 0; i < len(refs); i++ {
			for j := i + 1; j < len(refs); j++ {
				if refs[j].Span.Lo >= refs[i].Span.Hi {
					break
				}
				a, b := refs[i], refs[j]
				lo := maxU64(a.Span.Lo, b.Span.Lo)
				hi := minU64(a.Span.Hi, b.Span.Hi)
				if lo < hi && a.Issued == b.Issued && a.Site != b.Site {
					return fmt.Errorf("issuance: tier %s ambiguous same-era issue at [%d,%d) by %s and %s",
						tier, lo, hi, a.Site, b.Site)
				}
			}
		}
	}
	return nil
}

// winner picks the deterministic version of a slot: latest era at or before at,
// then smallest site.
func winner(refs []spanRef, idx uint64, at Era) (spanRef, bool) {
	var best spanRef
	found := false
	for _, r := range refs {
		if !r.Span.Contains(idx) || r.Issued > at {
			continue
		}
		if !found || r.Issued > best.Issued || (r.Issued == best.Issued && r.Site < best.Site) {
			best = r
			found = true
		}
	}
	return best, found
}

// LookupEntry resolves a key to the concrete version in force at era at. It does
// not expand ranges, so it is safe for deep sparse universes.
func LookupEntry(l IssuanceLog, key EntryKey, at Era) (Entry, bool) {
	ref, ok := winner(l.spansByTier()[key.Tier()], key.Index, at)
	if !ok {
		return Entry{}, false
	}
	return Entry{
		Index:  key.Index,
		Tier:   key.Tier(),
		Era:    ref.Issued,
		Site:   ref.Site,
		Serial: stableSerial(key, ref.Issued, ref.Site),
	}, true
}

// TotalIssued returns the total number of leaf ordinals covered by issued
// spans, clamped to the universe. It bounds the cost of materialization without
// depending on the size of the ordinal space.
func (l IssuanceLog) TotalIssued() uint64 {
	var total uint64
	for _, ks := range l.Spans {
		sp := clampSpan(ks.Span, l.Limit)
		total += sp.Len()
		if total > maxMaterialize {
			return total
		}
	}
	return total
}

// MaterializeEntries expands issued ranges into every distinct version they
// produced. Each (key, era, site) is one version; reissues share a key but get
// their own entry so the commitment still authenticates the older consumed
// version. Different purposes or queue generations at the same ordinal remain
// separate keys throughout.
func MaterializeEntries(l IssuanceLog) ([]Entry, error) {
	if err := l.checkTierConsistency(); err != nil {
		return nil, err
	}
	var total uint64
	for _, ks := range l.Spans {
		sp := clampSpan(ks.Span, l.Limit)
		if !sp.Valid() {
			continue
		}
		total += sp.Len()
		if total > maxMaterialize {
			return nil, fmt.Errorf("issuance: refusing to expand more than %d leaves", maxMaterialize)
		}
	}
	versions := make(map[VersionID]Entry)
	for _, ks := range l.Spans {
		sp := clampSpan(ks.Span, l.Limit)
		if !sp.Valid() {
			continue
		}
		for i := sp.Lo; i < sp.Hi; i++ {
			key := EntryKey{Index: i, Purpose: ks.Tier.Purpose, Queue: ks.Tier.Queue}
			id := VersionID{Key: key, Era: ks.Issued, Site: ks.Site,
				Serial: stableSerial(key, ks.Issued, ks.Site)}
			if _, seen := versions[id]; seen {
				continue
			}
			versions[id] = Entry{
				Index:  i,
				Tier:   ks.Tier,
				Era:    ks.Issued,
				Site:   ks.Site,
				Serial: id.Serial,
			}
		}
	}
	out := make([]Entry, 0, len(versions))
	for _, e := range versions {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].VersionID().Less(out[j].VersionID()) })
	return out, nil
}

// ComputeEntries materializes the world's issuance log when it is small enough.
func (w *World) ComputeEntries() ([]Entry, error) {
	if len(w.Issuance.Entries) > 0 {
		return w.Issuance.Entries, nil
	}
	entries, err := MaterializeEntries(w.Issuance)
	if err != nil {
		return nil, err
	}
	w.Issuance.Entries = entries
	return entries, nil
}

func maxU64(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}
