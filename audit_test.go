package fixture

import (
	"math/rand"
	"sort"
	"testing"
)

// --- interval basics ---

func TestSpanSetNormalizeAndSetOps(t *testing.T) {
	a := NewSpanSet(Span{0, 4}, Span{2, 6}, Span{8, 9})
	if got, want := a.String(), "{[0,6),[8,9)}"; got != want {
		t.Fatalf("normalize: got %s want %s", got, want)
	}
	b := NewSpanSet(Span{3, 10})
	if got := a.Intersect(b).String(); got != "{[3,6),[8,9)}" {
		t.Fatalf("intersect: %s", got)
	}
	if got := a.Subtract(b).String(); got != "{[0,3)}" {
		t.Fatalf("subtract: %s", got)
	}
	if got := a.Union(b).String(); got != "{[0,10)}" {
		t.Fatalf("union: %s", got)
	}
	if !a.Contains(5) || a.Contains(6) || a.Contains(7) {
		t.Fatalf("contains boundary wrong")
	}
}

func TestSpanSetRandomAgainstBitmap(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	const n = 64
	for iter := 0; iter < 200; iter++ {
		var as, bs []Span
		for i := 0; i < 4; i++ {
			lo := uint64(rng.Intn(n))
			hi := lo + uint64(rng.Intn(n)-int(lo)+1)
			if hi > n {
				hi = n
			}
			if hi > lo {
				as = append(as, Span{lo, hi})
			}
			lo = uint64(rng.Intn(n))
			hi = lo + uint64(rng.Intn(n)-int(lo)+1)
			if hi > n {
				hi = n
			}
			if hi > lo {
				bs = append(bs, Span{lo, hi})
			}
		}
		A, B := NewSpanSet(as...), NewSpanSet(bs...)
		am, bm := bitmap(A, n), bitmap(B, n)
		check := func(name string, got SpanSet, want func(int) bool) {
			gm := bitmap(got, n)
			for i := 0; i < n; i++ {
				if gm[i] != want(i) {
					t.Fatalf("%s mismatch at %d (iter %d)", name, i, iter)
				}
			}
		}
		check("union", A.Union(B), func(i int) bool { return am[i] || bm[i] })
		check("intersect", A.Intersect(B), func(i int) bool { return am[i] && bm[i] })
		check("subtract", A.Subtract(B), func(i int) bool { return am[i] && !bm[i] })
	}
}

func bitmap(s SpanSet, n int) []bool {
	out := make([]bool, n)
	for i := 0; i < n; i++ {
		out[i] = s.Contains(uint64(i))
	}
	return out
}

// --- dyadic cover / compression ---

func TestCoverAgainstBruteForce(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	for iter := 0; iter < 500; iter++ {
		limit := uint64(1 + rng.Intn(64))
		lo := uint64(rng.Intn(int(limit)))
		hi := lo + uint64(1+rng.Intn(int(limit-lo)))
		sp := Span{lo, hi}
		cover := Cover(sp, limit)
		var got []uint64
		for _, d := range cover {
			if d.Base&(d.Size()-1) != 0 {
				t.Fatalf("cover node not aligned: %+v", d)
			}
			if d.Base+d.Size() > limit {
				t.Fatalf("cover node exceeds limit: %+v limit %d", d, limit)
			}
			for i := d.Base; i < d.Base+d.Size(); i++ {
				got = append(got, i)
			}
		}
		sort.Slice(got, func(i, j int) bool { return got[i] < got[j] })
		if len(got) != int(sp.Len()) {
			t.Fatalf("cover length %d != span length %d (%s)", len(got), sp.Len(), sp)
		}
		for i, v := range got {
			if v != sp.Lo+uint64(i) {
				t.Fatalf("cover does not tile span %s at %d", sp, i)
			}
		}
		canon := CoverCanonical(sp)
		if !DyadicSet(canon, limit).Equal(DyadicSet(cover, limit)) {
			t.Fatalf("canonical cover differs from cover for %s", sp)
		}
		// Canonical must be maximal: no two adjacent equal-level siblings.
		for i := 0; i+1 < len(canon); i++ {
			if _, ok := mergeAdjacent(canon[i], canon[i+1]); ok {
				t.Fatalf("canonical cover not merged for %s: %v", sp, canon)
			}
		}
	}
}

func TestMergeCompleteOnlyCompleteSiblings(t *testing.T) {
	// Two [0,1) and [1,2) merge into [0,2).
	got := mergeComplete([]Dyadic{{0, 0}, {1, 0}})
	if len(got) != 1 || got[0] != (Dyadic{0, 1}) {
		t.Fatalf("complete siblings should merge: %v", got)
	}
	// [0,1) and [2,3) have a gap and must not merge.
	got = mergeComplete([]Dyadic{{0, 0}, {2, 0}})
	if len(got) != 2 {
		t.Fatalf("gapped siblings must not merge: %v", got)
	}
	// [1,2) and [2,3) are adjacent but not aligned siblings; their parent
	// [0,4) is incomplete, so they stay separate.
	got = mergeComplete([]Dyadic{{1, 0}, {2, 0}})
	if len(got) != 2 {
		t.Fatalf("unaligned adjacency must not merge: %v", got)
	}
}

func TestCompressionNeverMergesDifferentTiers(t *testing.T) {
	l := IssuanceLog{Limit: 8, Spans: []KeyedSpan{
		{Tier: Tier{PurposeLogin, 1}, Span: Span{0, 4}, Issued: 1, Site: "a"},
		{Tier: Tier{PurposeLogin, 2}, Span: Span{4, 8}, Issued: 1, Site: "a"},
	}}
	segs := l.Compact()
	if len(segs) != 2 {
		t.Fatalf("different queue generations must stay separate, got %d segments", len(segs))
	}
	for _, seg := range segs {
		for _, d := range seg.Nodes {
			if d.Level > 2 {
				t.Fatalf("tier %s merged across a tier boundary: %+v", seg.Tier, d)
			}
		}
	}
	// And the same for purposes.
	l2 := IssuanceLog{Limit: 8, Spans: []KeyedSpan{
		{Tier: Tier{PurposeLogin, 1}, Span: Span{0, 4}, Issued: 1, Site: "a"},
		{Tier: Tier{PurposeRefresh, 1}, Span: Span{4, 8}, Issued: 1, Site: "a"},
	}}
	if segs := l2.Compact(); len(segs) != 2 {
		t.Fatalf("different purposes must stay separate, got %d", len(segs))
	}
}

// --- reference: overlap, generation skip, entanglement ---

func TestSmallWorldReferenceConsistent(t *testing.T) {
	w := SmallWorld()
	rep, err := Audit(w)
	if err != nil {
		t.Fatal(err)
	}
	ref := rep.Reference
	if ref == nil || !ref.Consistent() {
		t.Fatalf("range audit diverged from per-leaf reference: %+v", ref)
	}
	// Overlap at 2 and 3: login [0,8) overlaps the era-4 reissue [2,4).
	if !containsU64(ref.OverlapLeaves, 2) || !containsU64(ref.OverlapLeaves, 3) {
		t.Fatalf("expected overlap at 2,3; got %v", ref.OverlapLeaves)
	}
	// The era-1 revocation at ordinal 2 predates the era-4 reissue: skipped.
	if !containsU64(ref.GenerationSkip, 2) {
		t.Fatalf("expected generation-skipped revocation at ordinal 2; got %v", ref.GenerationSkip)
	}
	// Ordinal 4 is revoked for login but refresh is still valid there, so the
	// ordinal remains covered: entanglement must not mask refresh.
	if !containsU64(ref.Entangled, 4) {
		t.Fatalf("expected purpose entanglement at ordinal 4; got %v", ref.Entangled)
	}
	if !rep.Cover.Contains(4) {
		t.Fatalf("ordinal 4 should stay covered via refresh")
	}
	// Deleg [12,16) is signed by a failed site and must be unproven.
	if rep.Cover.Contains(13) {
		t.Fatalf("ordinal 13 has only a failed-signature issue and must be unproven")
	}
	if !rep.Unproven.Contains(13) {
		t.Fatalf("ordinal 13 must appear in the unproven range")
	}
}

func TestCoverAndUnprovenPartition(t *testing.T) {
	rep, err := Audit(SmallWorld())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Cover.Intersect(rep.Unproven).Empty() {
		t.Fatalf("cover and unproven overlap")
	}
	if got := rep.Cover.Len() + rep.Unproven.Len(); got != rep.Limit {
		t.Fatalf("cover+unproven = %d, want %d", got, rep.Limit)
	}
	// The compressed segments must reconstruct exactly the cover.
	var union SpanSet
	for _, seg := range rep.Segments {
		union = union.Union(DyadicSet(seg.Nodes, rep.Limit))
	}
	if !union.Equal(rep.Cover) {
		t.Fatalf("segments %s do not reconstruct cover %s", union, rep.Cover)
	}
}

// --- misacceptance witnesses ---

func TestMisacceptanceWitnessesVerify(t *testing.T) {
	rep, err := Audit(SmallWorld())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Misaccepted) != 3 {
		t.Fatalf("expected 3 misacceptances, got %d: %+v", len(rep.Misaccepted), rep.Misaccepted)
	}
	byIndex := map[uint64]ItemResult{}
	for _, it := range rep.Misaccepted {
		byIndex[it.Key.Index] = it
	}
	never, ok := byIndex[9]
	if !ok || never.SnapshotStatus != StatusNotIssued {
		t.Fatalf("delegate at 9 was never issued and must be misaccepted: %+v", never)
	}
	if never.Absence == nil || !never.Absence.Verify(rep.Root) {
		t.Fatalf("never-issued item needs a verifiable absence witness")
	}
	deleg, ok := byIndex[13]
	if !ok || deleg.SnapshotStatus != StatusUnverified {
		t.Fatalf("delegate at 13 should be misaccepted as unverified: %+v", deleg)
	}
	if deleg.LeafProof == nil || !deleg.LeafProof.Verify(rep.Root) {
		t.Fatalf("delegate leaf/ancestor witness must verify against the root")
	}
	drift, ok := byIndex[3]
	if !ok || drift.SnapshotStatus != StatusVersionDrift {
		t.Fatalf("stale version at 3 should be misaccepted as drift: %+v", drift)
	}
	// The witness pins the genuinely issued era-4 version, not the stale one.
	if drift.LeafProof == nil || !drift.LeafProof.Verify(rep.Root) {
		t.Fatalf("drift witness must verify")
	}
	// The stale version was issued in era 2 too, so its own leaf also exists.
	if stale, ok := BuildMerkleTree(rep.Entries).Prove(VersionID{
		Key: EntryKey{Index: 3, Purpose: PurposeLogin, Queue: 1}, Era: 2, Site: "alpha",
		Serial: stableSerial(EntryKey{Index: 3, Purpose: PurposeLogin, Queue: 1}, 2, "alpha"),
	}); !ok || !stale.Verify(rep.Root) {
		t.Fatalf("old consumed version must still have a verifiable leaf")
	}
}

func TestAbsenceWitnessForNeverIssued(t *testing.T) {
	tree := BuildMerkleTree([]Entry{
		{Index: 0, Tier: Tier{PurposeLogin, 1}, Era: 1, Site: "a", Serial: 10},
		{Index: 2, Tier: Tier{PurposeLogin, 1}, Era: 1, Site: "a", Serial: 11},
	})
	ap, ok := tree.ProveAbsence(VersionID{Key: EntryKey{Index: 1, Purpose: PurposeLogin, Queue: 1}, Era: 1, Site: "a"})
	if !ok {
		t.Fatal("expected an absence proof")
	}
	if !ap.Verify(tree.Root) {
		t.Fatal("absence proof must verify")
	}
	if ap.Predecessor == nil || ap.Predecessor.Index != 0 || ap.Successor == nil || ap.Successor.Index != 2 {
		t.Fatalf("absence bracket wrong: %v .. %v", ap.Predecessor, ap.Successor)
	}
}

// --- offline binding ---

func TestConfirmationMustBindConsumedVersion(t *testing.T) {
	rep, err := Audit(SmallWorld())
	if err != nil {
		t.Fatal(err)
	}
	if rep.BindingOK {
		t.Fatalf("confirmation bound the reissue, not the consumed era-2 version")
	}
	if len(rep.BindingErrs) != 1 {
		t.Fatalf("expected exactly one binding error, got %v", rep.BindingErrs)
	}
	if rep.BindingErrs[0].Key.Index != 3 {
		t.Fatalf("binding error should be at ordinal 3, got %v", rep.BindingErrs[0])
	}
}

func TestConfirmationBindsConsumedVersionWhenCorrect(t *testing.T) {
	w := SmallWorld()
	// Fix the binding to reference what was actually consumed at ordinal 3.
	for i, it := range w.Batch {
		if it.Key.Index == 3 {
			w.Confirm.Bindings[i] = it.Version
		}
	}
	rep, err := Audit(w)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.BindingOK {
		t.Fatalf("binding should succeed when it pins the consumed version: %v", rep.BindingErrs)
	}
}

// --- sparse incremental revocation ---

func TestSparseDeepRevocationVisitCount(t *testing.T) {
	const depth = 40
	w := SparseWorld(depth)
	rep, err := AuditSparse(w)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Updates) != 1 {
		t.Fatalf("expected one update, got %d", len(rep.Updates))
	}
	up := rep.Updates[0]
	// A single ordinal at maximum depth costs one visited node per level from
	// the root down to the leaf, inclusive.
	if want := depth + 1; up.NodesAccessed != want {
		t.Fatalf("visited %d nodes, want %d for depth %d", up.NodesAccessed, want, depth)
	}
	if len(up.Canonical) != 1 || up.Canonical[0] != (Dyadic{Base: (uint64(1) << depth) - 1, Level: 0}) {
		t.Fatalf("canonical range wrong: %v", up.Canonical)
	}
	if !rep.Revoked.Equal(NewSpanSet(Span{(uint64(1) << depth) - 1, uint64(1) << depth})) {
		t.Fatalf("revoked union wrong: %s", rep.Revoked)
	}
	// Only the boundary path to the leaf should be materialized, not the range.
	if rep.Materialized != 1 {
		t.Fatalf("materialized %d full nodes, want 1 (the leaf)", rep.Materialized)
	}
}

func TestSparseFullBlockShortCircuits(t *testing.T) {
	tree, err := NewSparseTree(1 << 10)
	if err != nil {
		t.Fatal(err)
	}
	// Revoking an aligned half-universe should mark the root's child full and
	// not descend into it.
	up := tree.Revoke(Span{0, 1 << 9})
	// root + left child, then the full child stops recursion.
	if up.NodesAccessed > 3 {
		t.Fatalf("aligned full block should short-circuit, visited %d nodes", up.NodesAccessed)
	}
	if !tree.Revoked().Equal(NewSpanSet(Span{0, 1 << 9})) {
		t.Fatalf("revoked set wrong: %s", tree.Revoked())
	}
}

func TestSparseMatchesRangeRevocation(t *testing.T) {
	// Two disjoint revocations; the sparse union must match the interval union.
	tree, err := NewSparseTree(1 << 16)
	if err != nil {
		t.Fatal(err)
	}
	tree.Revoke(Span{100, 3500})
	tree.Revoke(Span{5000, 5001})
	want := NewSpanSet(Span{100, 3500}, Span{5000, 5001})
	if !tree.Revoked().Equal(want) {
		t.Fatalf("sparse revoked %s != interval union %s", tree.Revoked(), want)
	}
}

// --- public fixture ---

func TestFixtureWorldAudit(t *testing.T) {
	f, err := LoadFixture("fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	w, err := FixtureWorld(*f)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Audit(w)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Reference.Consistent() {
		t.Fatalf("fixture reference check failed: %+v", rep.Reference)
	}
	if got := rep.Cover.Len() + rep.Unproven.Len(); got != w.Limit {
		t.Fatalf("cover+unproven != limit")
	}
	if !containsU64(rep.Reference.OverlapLeaves, 2) {
		t.Fatalf("fixture overlap at ordinal 2 not detected: %v", rep.Reference.OverlapLeaves)
	}
}
