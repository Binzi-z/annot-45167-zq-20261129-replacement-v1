package audit

import (
	"fmt"
	"sort"
)

// Evaluate re-checks every recorded acceptance in chronological order. It
// returns findings only for acceptances that were WRONGLY accepted; a correct
// acceptance produces no finding. Each finding carries a leaf witness (and
// ancestors) that an independent auditor can resolve and re-verify with
// VerifyWitness.
//
// Consumption is threaded through the walk: an offline presentation consumes
// its version, and a later second confirmation is only valid if it binds a
// version that was actually consumed earlier.
func (ix *Index) Evaluate() []Finding {
	order := make([]int, len(ix.Scenario.Acceptances))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		x, y := ix.Scenario.Acceptances[order[a]], ix.Scenario.Acceptances[order[b]]
		if x.Era != y.Era {
			return x.Era < y.Era
		}
		if x.At != y.At {
			return x.At < y.At
		}
		return order[a] < order[b]
	})

	consumed := map[VersionRef]int{}
	out := []Finding{}
	for _, idx := range order {
		a := &ix.Scenario.Acceptances[idx]
		// The binding check runs before the acceptance is recorded as a
		// consumption, so a confirmation can never bind itself.
		if f := ix.checkKnown(*a); f != nil {
			out = append(out, *f)
		} else if f := ix.checkEra(*a); f != nil {
			out = append(out, *f)
		} else if f := ix.checkRevoked(*a); f != nil {
			out = append(out, *f)
		} else if f := ix.checkSignature(*a); f != nil {
			out = append(out, *f)
		} else if f := ix.checkOfflineBinding(*a, consumed); f != nil {
			out = append(out, *f)
		}
		// Every offline presentation claims to consume its version, whether
		// or not the verifier should have accepted it.
		if a.Offline {
			consumed[a.ref()]++
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Era != out[j].Era {
			return out[i].Era < out[j].Era
		}
		if out[i].Leaf != out[j].Leaf {
			return out[i].Leaf < out[j].Leaf
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

// Findings is the shorthand used by Snapshot.
func (ix *Index) Findings() []Finding { return ix.Evaluate() }

// checkKnown reports an acceptance naming a credential version that the
// issuance log does not contain. A leaf that carries the requested purpose
// and queue but not the requested version is an unknown version of a real
// layer; a leaf whose layer has a different purpose/queue is a mismatch.
func (ix *Index) checkKnown(a Acceptance) *Finding {
	m := ix.Version(a.Leaf, a.Purpose, a.Queue, a.Version)
	if m != nil {
		return nil
	}
	f := &Finding{
		Kind:    RejectUnknownCredential,
		Leaf:    a.Leaf,
		Purpose: a.Purpose,
		Queue:   a.Queue,
		Version: a.Version,
		Era:     a.Era,
	}
	layers := ix.ManifestsOf(a.Leaf)
	// Prefer the layer with the requested purpose and queue, if any.
	for _, l := range layers {
		if l.Purpose == a.Purpose && l.Queue == a.Queue {
			cur := ix.Current(l.Leaf, l.Purpose, l.Queue)
			f.Witness = ix.ancestorWitness(cur)
			return f
		}
	}
	if len(layers) > 0 {
		// The leaf exists, but not under this purpose/queue: surface the
		// layer that actually occupies it as the mismatch witness.
		real := layers[len(layers)-1]
		f.Kind = RejectPurposeMismatch
		f.Purpose = real.Purpose
		f.Queue = real.Queue
		f.Version = real.Version
		f.Witness = ix.ancestorWitness(real)
	} else {
		f.Witness = []LandmarkRef{}
	}
	return f
}

// checkEra reports an acceptance presented before the credential layer was
// actually sealed, or with an era outside the published sequence. This is
// the stale/future presentation that an offline terminal must reject even
// though the version exists.
func (ix *Index) checkEra(a Acceptance) *Finding {
	if a.Era < 0 || a.Era >= len(ix.Scenario.Eras) {
		return &Finding{
			Kind:    RejectWrongEra,
			Leaf:    a.Leaf,
			Purpose: a.Purpose,
			Queue:   a.Queue,
			Version: a.Version,
			Era:     a.Era,
			Witness: []LandmarkRef{},
		}
	}
	m := ix.Version(a.Leaf, a.Purpose, a.Queue, a.Version)
	if m == nil {
		return nil
	}
	if a.Era < m.Era {
		return &Finding{
			Kind:      RejectWrongEra,
			Leaf:      m.Leaf,
			Purpose:   m.Purpose,
			Queue:     m.Queue,
			Version:   m.Version,
			Era:       a.Era,
			RevokedIn: 0,
			Witness:   ix.ancestorWitness(m),
		}
	}
	return nil
}

// checkRevoked reports an acceptance of a leaf revoked at or before the
// acceptance era. Revocation is global by original leaf number, so it applies
// under every purpose and every queue generation.
func (ix *Index) checkRevoked(a Acceptance) *Finding {
	m := ix.Version(a.Leaf, a.Purpose, a.Queue, a.Version)
	if m == nil {
		return nil
	}
	revokedIn, revoked := ix.RevokedAt(a.Leaf, a.Era)
	if !revoked {
		return nil
	}
	f := &Finding{
		Kind:      RejectRevoked,
		Leaf:      a.Leaf,
		Purpose:   m.Purpose,
		Queue:     m.Queue,
		Version:   m.Version,
		Era:       a.Era,
		RevokedIn: revokedIn,
	}
	// Witness: the presented layer and its renewal ancestors, plus (when the
	// revoking era sealed a later landmark at the same leaf that is not
	// already in the chain) that landmark.
	f.Witness = ix.ancestorWitness(m)
	if rev := ix.revokingLandmark(a.Leaf, revokedIn); rev != nil {
		ref := rev.Ref()
		if !containsRef(f.Witness, ref) {
			f.Witness = append(f.Witness, ref)
		}
	}
	return f
}

func containsRef(refs []LandmarkRef, want LandmarkRef) bool {
	for _, r := range refs {
		if r == want {
			return true
		}
	}
	return false
}

// checkSignature reports an acceptance of a manifest whose synthesized
// signature status is not verified.
func (ix *Index) checkSignature(a Acceptance) *Finding {
	m := ix.Version(a.Leaf, a.Purpose, a.Queue, a.Version)
	if m == nil || m.Sig == SigVerified {
		return nil
	}
	return &Finding{
		Kind:    RejectBadSignature,
		Leaf:    m.Leaf,
		Purpose: m.Purpose,
		Queue:   m.Queue,
		Version: m.Version,
		Era:     a.Era,
		Witness: ix.ancestorWitness(m),
	}
}

// checkOfflineBinding enforces the offline-completion rule: a second
// confirmation uploaded after an offline session must bind the version the
// client actually consumed earlier.
//
//   - no binding at all -> unbound-version;
//   - binding to a version that was never consumed offline before now, or to
//     the presented version itself -> bound-version-mismatch;
//   - a version consumed offline more than once -> double-consumption.
func (ix *Index) checkOfflineBinding(a Acceptance, consumed map[VersionRef]int) *Finding {
	if !a.SecondConfirm {
		return nil
	}
	m := ix.Version(a.Leaf, a.Purpose, a.Queue, a.Version)
	if m == nil {
		return nil
	}
	if a.Binds == nil {
		return &Finding{
			Kind:    RejectUnboundVersion,
			Leaf:    m.Leaf,
			Purpose: m.Purpose,
			Queue:   m.Queue,
			Version: m.Version,
			Era:     a.Era,
			Witness: ix.ancestorWitness(m),
		}
	}
	b := *a.Binds
	// The binding must refer to the same lineage.
	if b.Leaf != a.Leaf || b.Purpose != a.Purpose || b.Queue != a.Queue {
		return &Finding{
			Kind:     RejectVersionMismatch,
			Leaf:     m.Leaf,
			Purpose:  m.Purpose,
			Queue:    m.Queue,
			Version:  m.Version,
			Era:      a.Era,
			BoundRef: b.String(),
			Witness:  ix.bindWitness(m, nil),
		}
	}
	consumedVersion := ix.Version(b.Leaf, b.Purpose, b.Queue, b.Version)
	if consumedVersion == nil || b.Version >= m.Version {
		return &Finding{
			Kind:     RejectVersionMismatch,
			Leaf:     m.Leaf,
			Purpose:  m.Purpose,
			Queue:    m.Queue,
			Version:  m.Version,
			Era:      a.Era,
			BoundRef: b.String(),
			Witness:  ix.bindWitness(m, consumedVersion),
		}
	}
	if consumed[b] == 0 {
		// The bound version was never actually spent offline before this
		// confirmation; binding to a version that was not consumed is not a
		// real second confirmation.
		return &Finding{
			Kind:     RejectVersionMismatch,
			Leaf:     m.Leaf,
			Purpose:  m.Purpose,
			Queue:    m.Queue,
			Version:  m.Version,
			Era:      a.Era,
			BoundRef: b.String(),
			Witness:  ix.bindWitness(m, consumedVersion),
		}
	}
	if consumed[b] > 1 {
		return &Finding{
			Kind:     RejectDoubleConsumption,
			Leaf:     m.Leaf,
			Purpose:  m.Purpose,
			Queue:    m.Queue,
			Version:  m.Version,
			Era:      a.Era,
			BoundRef: b.String(),
			Witness:  ix.bindWitness(m, consumedVersion),
		}
	}
	return nil
}

// bindWitness builds the witness for a binding finding: the presented
// manifest followed by the consumed version's ancestors (when known),
// de-duplicated and in chain order.
func (ix *Index) bindWitness(presented, bound *Manifest) []LandmarkRef {
	w := ix.ancestorWitness(presented)
	if bound != nil {
		for _, r := range ix.ancestorWitness(bound) {
			if !containsRef(w, r) {
				w = append(w, r)
			}
		}
	}
	return w
}

// ancestorWitness returns a manifest and its renewal ancestors, newest
// first, back to genesis. It is the verifiable leaf-and-ancestors witness.
func (ix *Index) ancestorWitness(m *Manifest) []LandmarkRef {
	if m == nil {
		return []LandmarkRef{}
	}
	out := []LandmarkRef{}
	cur := m
	for cur != nil {
		out = append(out, cur.Ref())
		if cur.Version == genesisVersion {
			break
		}
		cur = ix.Version(cur.Leaf, cur.Purpose, cur.Queue, cur.Version-1)
	}
	return out
}

// revokingLandmark returns the earliest manifest at the leaf sealed at or
// after the revoking era, or nil when none exists.
func (ix *Index) revokingLandmark(leaf int64, revokedIn int) *Manifest {
	var best *Manifest
	for _, m := range ix.ManifestsOf(leaf) {
		if m.Era < revokedIn {
			continue
		}
		if best == nil || m.Version < best.Version {
			best = m
		}
	}
	return best
}

// VerifyWitness resolves every landmark in a finding and re-checks that it
// is present at the stated era/version. It returns nil when the witness is
// sound.
func (ix *Index) VerifyWitness(f Finding) error {
	if len(f.Witness) == 0 {
		// Only a leaf with no layers at all may have an empty witness.
		if f.Kind == RejectUnknownCredential && len(ix.ManifestsOf(f.Leaf)) == 0 {
			return nil
		}
		return fmt.Errorf("audit: finding %s has no witness", f.Kind)
	}
	first := f.Witness[0]
	if first.Leaf != f.Leaf {
		return fmt.Errorf("audit: witness head %s does not name leaf %d", first, f.Leaf)
	}
	seen := map[LandmarkRef]bool{}
	for _, ref := range f.Witness {
		if seen[ref] {
			return fmt.Errorf("audit: witness repeats landmark %s", ref)
		}
		seen[ref] = true
		got := ix.Lookup(ref)
		if got == nil {
			return fmt.Errorf("audit: witness landmark %s cannot be resolved", ref)
		}
		if got.Era != ref.Era || got.Version != ref.Version {
			return fmt.Errorf("audit: witness landmark %s resolves to a different layer", ref)
		}
	}
	return nil
}
