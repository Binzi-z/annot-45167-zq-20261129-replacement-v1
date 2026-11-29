package audit

// Coverage builds the minimal consistent valid-credential coverage for one
// purpose over the whole index. A leaf counts as covered only when some
// credential layer of that purpose at the leaf carries a verified signature
// AND the leaf is not revoked. Revocation is global and by original leaf
// number, so it taints every purpose and every queue generation that covers
// the leaf. This is exactly the rule RefCoverage checks leaf by leaf.
//
// Entries of different purposes are never merged with each other: coverage
// is computed per purpose and compressed only within that purpose.
func (ix *Index) Coverage(purpose string) []Span {
	limit := ix.Scenario.IndexLimit
	entitled := make([]bool, limit)
	for _, e := range ix.Scenario.Manifests {
		if e.Purpose != purpose || e.Sig != SigVerified {
			continue
		}
		if ix.isRevoked(e.Leaf) {
			continue
		}
		entitled[e.Leaf] = true
	}
	return MaximalCover(entitled, 0)
}

// Unproven returns the aligned gaps of [0,IndexLimit) that are not part of
// the valid coverage for the purpose.
func (ix *Index) Unproven(purpose string, coverage []Span) []Span {
	return Complement(0, ix.Scenario.IndexLimit, coverage)
}

func clampSpan(s Span, limit int64) (int64, int64) {
	lo, hi := s.Lo, s.Hi
	if lo < 0 {
		lo = 0
	}
	if hi > limit {
		hi = limit
	}
	if hi < lo {
		hi = lo
	}
	return lo, hi
}

func (ix *Index) isRevoked(leaf int64) bool {
	_, ok := ix.revokeEra[leaf]
	return ok
}

// Snapshot builds the minimal consistent inventory: per-purpose valid
// coverage, the unproven ranges, the false-accept findings with witnesses,
// and summary statistics.
func (ix *Index) Snapshot() Snapshot {
	snap := Snapshot{
		Coverage: map[string][]Span{},
		Unproven: map[string][]Span{},
	}
	leaves := map[int64]bool{}
	for _, purpose := range ix.Purposes() {
		cov := ix.Coverage(purpose)
		snap.Coverage[purpose] = cov
		snap.Unproven[purpose] = ix.Unproven(purpose, cov)
	}
	for _, m := range ix.Scenario.Manifests {
		leaves[m.Leaf] = true
	}
	snap.Findings = ix.Findings()
	snap.Stats = Stats{
		Leaves:         len(leaves),
		Revoked:        len(ix.revokeEra),
		Findings:       len(snap.Findings),
		UnprovenSegs:   countSpans(snap.Unproven),
		DistinctLeaves: len(leaves),
	}
	return snap
}

func countSpans(m map[string][]Span) int {
	n := 0
	for _, v := range m {
		n += len(v)
	}
	return n
}
