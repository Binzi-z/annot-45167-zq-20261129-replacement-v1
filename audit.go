package fixture

import (
	"fmt"
	"sort"
)

// ItemStatus is the audit verdict for one credential key on the batch.
type ItemStatus string

const (
	StatusValid        ItemStatus = "valid"         // verified, unrevoked, in-TTL
	StatusRevoked      ItemStatus = "revoked"       // cancelled by an in-effect revocation
	StatusExpired      ItemStatus = "expired"       // session credential outside its TTL
	StatusUnverified   ItemStatus = "unverified"    // signature missing/unknown/failed
	StatusNotIssued    ItemStatus = "not-issued"    // no such version was issued
	StatusVersionDrift ItemStatus = "version-drift" // consumed version != snapshot version
)

// ItemResult is per-credential audit output. The witness always pins the exact
// version the terminal consumed, so an acceptance can be checked against the
// signed root even after the world moved on.
type ItemResult struct {
	Key            EntryKey
	Status         ItemStatus // verdict re-verification reaches at AuditEra
	SnapshotStatus ItemStatus // verdict that was already true at SnapshotEra
	Misaccepted    bool       // terminal accepted a credential invalid at snapshot
	Reason         string
	Consumed       ConsumedVersion // the exact version the terminal consumed
	Entry          *Entry          // version in force at the snapshot era, if any
	LeafProof      *MerkleProof
	Absence        *AbsenceProof
	Revocation     *Revocation
	Accepted       bool
	Revoked        bool
	InCover        bool
}

// WitnessValid reports whether the attached leaf or absence witness verifies
// against the signed root.
func (r ItemResult) WitnessValid(root [32]byte) bool {
	if r.LeafProof != nil {
		return r.LeafProof.Verify(root)
	}
	if r.Absence != nil {
		return r.Absence.Verify(root)
	}
	return false
}

// CoverSegmentResult is one surviving verified record after masking.
type CoverSegmentResult struct {
	Tier     Tier
	Coverage SpanSet
	Nodes    []Dyadic
}

// SiteSummary is the synthesized directory row shown in the report.
type SiteSummary struct {
	ID             string
	Retained       []Purpose
	CompressedOnly bool
	Signatures     []string
}

// AuditReport is the full local audit result.
type AuditReport struct {
	WorldName    string
	AuditTime    string
	SnapshotTime string
	SnapshotEra  Era
	AuditEra     Era
	TTL          Era
	Limit        uint64
	Sites        []SiteSummary
	Entries      []Entry
	Issued       []CoverSegment
	Root         [32]byte
	RootHex      string
	Segments     []CoverSegmentResult
	Cover        SpanSet // minimal consistent valid coverage
	Unproven     SpanSet // indices with no valid, unrevoked evidence
	Batch        []ItemResult
	Misaccepted  []ItemResult
	BindingErrs  []BindingError
	BindingOK    bool
	Reference    *ReferenceResult
}

// evidence holds range-level coverage per tier.
type evidence struct {
	issued  map[Tier]SpanSet // winner verified and within TTL at the audit era
	revoked map[Tier]SpanSet // subset of issued revoked in effect
}

func (e evidence) surviving(tier Tier) SpanSet {
	return e.issued[tier].Subtract(e.revoked[tier])
}

type spanCandidate struct {
	span     Span
	era      Era
	site     string
	verified bool
}

func clampSpan(sp Span, limit uint64) Span {
	if sp.Lo > limit {
		sp.Lo = limit
	}
	if sp.Hi > limit {
		sp.Hi = limit
	}
	return sp
}

// pickWinner returns the version in force at idx as of at: latest era wins, and
// the smallest site breaks same-era ties. It mirrors LookupEntry exactly.
func pickWinner(cands []spanCandidate, idx uint64, at Era) (spanCandidate, bool) {
	var best spanCandidate
	found := false
	for _, c := range cands {
		if !c.span.Contains(idx) || c.era > at {
			continue
		}
		if !found || c.era > best.era || (c.era == best.era && c.site < best.site) {
			best = c
			found = true
		}
	}
	return best, found
}

// tierRevocations returns the revocations in effect at the audit era scoped to
// the tier.
func tierRevocations(w *World, tier Tier) []Revocation {
	var out []Revocation
	for _, r := range w.Revocations {
		if r.Era > w.AuditEra {
			continue
		}
		if !inPurpose(r.Purposes, tier.Purpose) || !inQueue(r.Queues, tier.Queue) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// computeEvidence derives per-tier issued and revoked coverage exactly. It
// sweeps the elementary intervals induced by all issuance and revocation
// boundaries, so overlapping spans and cross-generation revocations are
// resolved without expanding the leaf space.
func computeEvidence(w *World) evidence {
	ev := evidence{issued: make(map[Tier]SpanSet), revoked: make(map[Tier]SpanSet)}
	for _, tier := range w.Issuance.Tiers() {
		var cands []spanCandidate
		boundary := map[uint64]bool{0: true, w.Limit: true}
		for _, ks := range w.Issuance.Spans {
			if ks.Tier != tier {
				continue
			}
			sp := clampSpan(ks.Span, w.Limit)
			if !sp.Valid() {
				continue
			}
			cands = append(cands, spanCandidate{
				span:     sp,
				era:      ks.Issued,
				site:     ks.Site,
				verified: w.Directory.Status(ks.Site, ks.Issued).Verified(),
			})
			boundary[sp.Lo] = true
			boundary[sp.Hi] = true
		}
		revs := tierRevocations(w, tier)
		for _, r := range revs {
			for _, sp := range r.Spans {
				sp = clampSpan(sp, w.Limit)
				if sp.Valid() {
					boundary[sp.Lo] = true
					boundary[sp.Hi] = true
				}
			}
		}
		pts := make([]uint64, 0, len(boundary))
		for p := range boundary {
			pts = append(pts, p)
		}
		sort.Slice(pts, func(i, j int) bool { return pts[i] < pts[j] })
		var issuedSpans, revokedSpans []Span
		for i := 0; i+1 < len(pts); i++ {
			lo, hi := pts[i], pts[i+1]
			if lo >= hi {
				continue
			}
			winner, ok := pickWinner(cands, lo, w.AuditEra)
			if !ok || !winner.verified {
				continue
			}
			if winner.era+w.TTL < w.AuditEra {
				continue // short-lived session credential already expired
			}
			issuedSpans = append(issuedSpans, Span{Lo: lo, Hi: hi})
			if revokedBy(revs, winner.era, lo) {
				revokedSpans = append(revokedSpans, Span{Lo: lo, Hi: hi})
			}
		}
		ev.issued[tier] = NewSpanSet(issuedSpans...)
		ev.revoked[tier] = NewSpanSet(revokedSpans...)
	}
	return ev
}

// revokedBy reports whether an in-effect revocation issued at or after the
// winning issue covers the ordinal. A revocation older than the winning issue
// belongs to a previous queue generation and cannot reach it.
func revokedBy(revs []Revocation, issueEra Era, idx uint64) bool {
	for _, r := range revs {
		if r.Era < issueEra {
			continue
		}
		if r.ordinalHit(idx) {
			return true
		}
	}
	return false
}

// Audit performs the offline audit of a synthesized world.
func Audit(w *World) (*AuditReport, error) {
	if err := w.Validate(); err != nil {
		return nil, err
	}
	// Expand versions only when the issued footprint is small enough. The range
	// audit still works for deep sparse universes, but a huge issued footprint
	// has no leaf-level commitment here.
	var entries []Entry
	if len(w.Issuance.Entries) > 0 {
		entries = w.Issuance.Entries
	} else if w.Issuance.TotalIssued() <= maxMaterialize {
		var err error
		entries, err = w.ComputeEntries()
		if err != nil {
			return nil, err
		}
	}
	if len(entries) == 0 && len(w.Batch) > 0 {
		return nil, fmt.Errorf("audit: batch scoring needs a materialized commitment")
	}
	tree := BuildMerkleTree(entries)
	ev := computeEvidence(w)

	rep := &AuditReport{
		WorldName:    w.Name,
		AuditTime:    w.Clock.TimeString(w.AuditEra),
		SnapshotTime: w.Clock.TimeString(w.SnapshotEra),
		SnapshotEra:  w.SnapshotEra,
		AuditEra:     w.AuditEra,
		TTL:          w.TTL,
		Limit:        w.Limit,
		Entries:      entries,
		Issued:       w.Issuance.CoverSegments(),
		Sites:        summarizeSites(w),
		Root:         tree.Root,
		RootHex:      tree.RootHex(),
	}

	for _, tier := range w.Issuance.Tiers() {
		rep.Cover = rep.Cover.Union(ev.surviving(tier))
	}
	rep.Unproven = w.Issuance.LimitSet().Subtract(rep.Cover)

	// Compressed surviving segments, one per tier. Compression never bridges
	// tiers; each tier's surviving coverage decomposes into maximal complete
	// aligned siblings.
	for _, tier := range w.Issuance.Tiers() {
		surviving := ev.surviving(tier)
		if surviving.Empty() {
			continue
		}
		var nodes []Dyadic
		for _, sp := range surviving.Spans() {
			nodes = append(nodes, CoverCanonical(sp)...)
		}
		rep.Segments = append(rep.Segments, CoverSegmentResult{
			Tier:     tier,
			Coverage: surviving,
			Nodes:    nodes,
		})
	}

	for i := range w.Batch {
		ir := scoreItem(w, tree, w.Batch[i])
		ir.Misaccepted = ir.Accepted && ir.SnapshotStatus != StatusValid
		rep.Batch = append(rep.Batch, ir)
		if ir.Misaccepted {
			rep.Misaccepted = append(rep.Misaccepted, ir)
		}
	}
	sort.Slice(rep.Misaccepted, func(i, j int) bool {
		return rep.Misaccepted[i].Key.Less(rep.Misaccepted[j].Key)
	})

	consumed := make([]ConsumedVersion, 0, len(w.Batch))
	for _, it := range w.Batch {
		consumed = append(consumed, it.Version)
	}
	rep.BindingErrs = w.Confirm.VerifyBinding(consumed)
	rep.BindingOK = len(rep.BindingErrs) == 0
	ref, err := ReferenceCheck(w)
	if err != nil {
		return nil, err
	}
	rep.Reference = ref
	return rep, nil
}

// scoreItem decides the verdict for one batch credential and attaches evidence.
//
// The offline terminal consumed the batch at SnapshotEra and accepted
// `Accepted` items. Re-verification happens later, at AuditEra. A misacceptance
// is an item the terminal accepted that was already invalid at SnapshotEra
// (revoked, expired, unverified or never issued) -- not one that merely got
// revoked between the snapshot and the audit.
func scoreItem(w *World, tree *MerkleTree, item SessionCredential) ItemResult {
	key := item.Key
	ir := ItemResult{Key: key, Accepted: item.Accepted, Consumed: item.Version}

	consumed := item.Version.VersionID()
	if p, ok := tree.Prove(consumed); ok {
		ir.LeafProof = &p
	} else if ap, ok := tree.ProveAbsence(consumed); ok {
		ir.Absence = &ap
	}

	// Version binding: the consumed version must be the one in force at the
	// offline snapshot era. A later reissue cannot be substituted in.
	snapshotEntry, inForce := LookupEntry(w.Issuance, key, w.SnapshotEra)
	if !inForce {
		ir.Status = StatusNotIssued
		ir.SnapshotStatus = StatusNotIssued
		ir.Reason = "no issuance covers this key at the offline snapshot era"
		return ir
	}
	ir.Entry = &snapshotEntry
	if consumed != snapshotEntry.VersionID() {
		ir.Status = StatusVersionDrift
		ir.SnapshotStatus = StatusVersionDrift
		ir.Reason = fmt.Sprintf("consumed %s != snapshot issue %s", consumed, snapshotEntry.VersionID())
		return ir
	}

	// Verdict at the snapshot era: what should the terminal have decided?
	ir.SnapshotStatus = verdictAt(w, key, snapshotEntry, w.SnapshotEra)
	// Verdict at the audit era: what does re-verification conclude now?
	ir.Status = verdictAt(w, key, snapshotEntry, w.AuditEra)
	if ir.Status == StatusRevoked {
		ir.Revoked = true
		ir.Revocation = effectiveRevocation(w, key, snapshotEntry.Era, w.AuditEra)
	}
	ir.InCover = ir.Status == StatusValid
	ir.Reason = fmt.Sprintf("snapshot=%s audit=%s", ir.SnapshotStatus, ir.Status)
	return ir
}

// verdictAt evaluates one fixed credential version at a given era, without
// substituting a later reissue of the same key.
func verdictAt(w *World, key EntryKey, e Entry, at Era) ItemStatus {
	if !w.Directory.Status(e.Site, e.Era).Verified() {
		return StatusUnverified
	}
	if e.Era+w.TTL < at {
		return StatusExpired
	}
	if r := effectiveRevocation(w, key, e.Era, at); r != nil {
		return StatusRevoked
	}
	return StatusValid
}

// effectiveRevocation returns a revocation in effect at `at` that covers the
// key's tier and ordinal and does not predate the winning issue.
func effectiveRevocation(w *World, key EntryKey, issueEra, at Era) *Revocation {
	for i := range w.Revocations {
		r := &w.Revocations[i]
		if r.Era > at || r.Era < issueEra {
			continue
		}
		if r.Covers(key.Tier(), key.Index) {
			return r
		}
	}
	return nil
}

// ReferenceResult is the naive leaf-by-leaf cross-check used for small data.
type ReferenceResult struct {
	LeafCount       int
	Cover           SpanSet
	Unproven        SpanSet
	CoverMismatch   []uint64
	UnprovenWrong   []uint64
	OverlapLeaves   []uint64 // ordinals covered by more than one raw span of the same slot
	OverlapCount    int
	NotYetEffective int      // revocations dated after the audit point (future generations)
	Effective       int      // revocations in effect
	GenerationSkip  []uint64 // in-effect revocations predating the winning issue (隔代撤销)
	Entangled       []uint64 // ordinals with a purpose-scoped revocation beside another purpose
	PurposesAtLeaf  map[uint64][]Purpose
	isCover         []bool
}

// Consistent reports whether the naive leaf check agrees with the range audit.
func (r *ReferenceResult) Consistent() bool {
	return len(r.CoverMismatch) == 0 && len(r.UnprovenWrong) == 0
}

// ReferenceCheck recomputes the cover and unproven set one leaf at a time and
// cross-checks overlap handling, out-of-generation revocations and
// purpose-tier entanglement. It only runs for small worlds.
func ReferenceCheck(w *World) (*ReferenceResult, error) {
	if w.Limit > maxMaterialize {
		return &ReferenceResult{}, nil
	}
	res := &ReferenceResult{
		LeafCount:      int(w.Limit),
		PurposesAtLeaf: make(map[uint64][]Purpose),
		isCover:        make([]bool, w.Limit),
	}
	for i := range w.Revocations {
		if w.Revocations[i].Era > w.AuditEra {
			res.NotYetEffective++
		} else {
			res.Effective++
		}
	}

	// Raw overlap detection across spans of the same slot.
	rawCount := make(map[EntryKey]int)
	for _, ks := range w.Issuance.Spans {
		sp := clampSpan(ks.Span, w.Limit)
		for idx := sp.Lo; idx < sp.Hi; idx++ {
			rawCount[EntryKey{Index: idx, Purpose: ks.Tier.Purpose, Queue: ks.Tier.Queue}]++
		}
	}
	seenOverlap := make(map[uint64]bool)
	for k, n := range rawCount {
		if n > 1 {
			res.OverlapCount += n - 1
			if !seenOverlap[k.Index] {
				seenOverlap[k.Index] = true
				res.OverlapLeaves = append(res.OverlapLeaves, k.Index)
			}
		}
	}
	sort.Slice(res.OverlapLeaves, func(i, j int) bool { return res.OverlapLeaves[i] < res.OverlapLeaves[j] })

	tiers := w.Issuance.Tiers()
	for idx := uint64(0); idx < w.Limit; idx++ {
		leafCovered := false
		for _, tier := range tiers {
			key := EntryKey{Index: idx, Purpose: tier.Purpose, Queue: tier.Queue}
			e, ok := LookupEntry(w.Issuance, key, w.AuditEra)
			if !ok {
				continue
			}
			res.PurposesAtLeaf[idx] = append(res.PurposesAtLeaf[idx], tier.Purpose)

			// Cross-generation revocation: a revocation predating the winning
			// issue must not revoke it.
			for i := range w.Revocations {
				r := &w.Revocations[i]
				if r.Era > w.AuditEra || !r.Covers(tier, idx) {
					continue
				}
				if r.Era < e.Era && !containsU64(res.GenerationSkip, idx) {
					res.GenerationSkip = append(res.GenerationSkip, idx)
				}
			}
			if !w.Directory.Status(e.Site, e.Era).Verified() {
				continue
			}
			if e.Era+w.TTL < w.AuditEra {
				continue
			}
			if effectiveRevocation(w, key, e.Era, w.AuditEra) != nil {
				continue
			}
			leafCovered = true
		}
		// Purpose entanglement: an in-effect revocation scoped to one purpose
		// must not mask a different purpose at the same ordinal.
		if entanglementAt(w, idx) && !containsU64(res.Entangled, idx) {
			res.Entangled = append(res.Entangled, idx)
		}
		res.isCover[idx] = leafCovered
		sort.Slice(res.PurposesAtLeaf[idx], func(a, b int) bool {
			return res.PurposesAtLeaf[idx][a] < res.PurposesAtLeaf[idx][b]
		})
	}

	// Compare the point-wise truth with the range-level evidence.
	ev := computeEvidence(w)
	for idx := uint64(0); idx < w.Limit; idx++ {
		rangeCovered := false
		for _, tier := range tiers {
			if ev.surviving(tier).Contains(idx) {
				rangeCovered = true
				break
			}
		}
		if res.isCover[idx] != rangeCovered {
			if rangeCovered {
				res.CoverMismatch = append(res.CoverMismatch, idx)
			} else {
				res.UnprovenWrong = append(res.UnprovenWrong, idx)
			}
		}
	}

	var cover, unproven []Span
	for idx := uint64(0); idx < w.Limit; idx++ {
		if res.isCover[idx] {
			cover = append(cover, Span{Lo: idx, Hi: idx + 1})
		} else {
			unproven = append(unproven, Span{Lo: idx, Hi: idx + 1})
		}
	}
	res.Cover = NewSpanSet(cover...)
	res.Unproven = NewSpanSet(unproven...)
	sort.Slice(res.GenerationSkip, func(i, j int) bool { return res.GenerationSkip[i] < res.GenerationSkip[j] })
	sort.Slice(res.Entangled, func(i, j int) bool { return res.Entangled[i] < res.Entangled[j] })
	return res, nil
}

// entanglementAt reports whether an in-effect, purpose-scoped revocation at idx
// coexists with a verified credential of a different purpose at the same
// ordinal.
func entanglementAt(w *World, idx uint64) bool {
	var scoped []Purpose
	for i := range w.Revocations {
		r := &w.Revocations[i]
		if r.Era > w.AuditEra || len(r.Purposes) == 0 || !r.ordinalHit(idx) {
			continue
		}
		scoped = append(scoped, r.Purposes...)
	}
	if len(scoped) == 0 {
		return false
	}
	for _, tier := range w.Issuance.Tiers() {
		if !w.Directory.Status(siteOf(w, tier, idx), eraOf(w, tier, idx)).Verified() {
			continue
		}
		for _, p := range scoped {
			if p != tier.Purpose {
				return true
			}
		}
	}
	return false
}

func siteOf(w *World, tier Tier, idx uint64) string {
	if e, ok := LookupEntry(w.Issuance, EntryKey{Index: idx, Purpose: tier.Purpose, Queue: tier.Queue}, w.AuditEra); ok {
		return e.Site
	}
	return ""
}

func eraOf(w *World, tier Tier, idx uint64) Era {
	if e, ok := LookupEntry(w.Issuance, EntryKey{Index: idx, Purpose: tier.Purpose, Queue: tier.Queue}, w.AuditEra); ok {
		return e.Era
	}
	return ^Era(0)
}

func containsU64(xs []uint64, x uint64) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
