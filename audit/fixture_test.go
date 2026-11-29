package audit

import (
	"fmt"
	"testing"
)

// TestFixtureReference checks the public fixture leaf-by-leaf. Geometry:
//
//	entry 0: [0,4) login  queue 3
//	entry 1: [4,8) refresh queue 3
//	entry 2: [2,4) login  queue 4
//
// Leaves 2 and 3 carry the same purpose (login) in two queue generations;
// that is a stacked layer, not a purpose entanglement, and must never be
// merged. Leaves 0..3 vs 4..7 are adjacent and complete but split across
// purpose (login vs refresh), so they must not merge either.
func TestFixtureReference(t *testing.T) {
	f, err := LoadFixture("../fixture.json")
	if err != nil {
		t.Fatalf("LoadFixture: %v", err)
	}
	rep := AnalyzeFixture(f)
	if !rep.Valid {
		t.Fatalf("fixture invalid: %s", rep.Error)
	}
	if rep.Limit != 8 {
		t.Fatalf("limit = %d, want 8", rep.Limit)
	}
	if len(rep.Layers) != 3 {
		t.Fatalf("layers = %d, want 3: %+v", len(rep.Layers), rep.Layers)
	}
	login3 := findLayer(rep, "login", 3)
	if login3 == nil {
		t.Fatal("missing login/q3 layer")
	}
	if spansToString(login3.Coverage) != "[0,4)" {
		t.Errorf("login/q3 coverage = %s, want [0,4)", spansToString(login3.Coverage))
	}
	if spansToString(login3.Unproven) != "[4,8)" {
		t.Errorf("login/q3 unproven = %s, want [4,8)", spansToString(login3.Unproven))
	}
	login4 := findLayer(rep, "login", 4)
	if login4 == nil || spansToString(login4.Coverage) != "[2,4)" {
		t.Errorf("login/q4 coverage = %v, want [2,4)", login4)
	}
	refresh3 := findLayer(rep, "refresh", 3)
	if refresh3 == nil || spansToString(refresh3.Coverage) != "[4,8)" {
		t.Errorf("refresh/q3 coverage = %v, want [4,8)", refresh3)
	}
	// No purpose entanglement: every entangled leaf is login-or-refresh only.
	if len(rep.Entangled) != 0 {
		t.Errorf("entangled leaves = %v, want none", rep.Entangled)
	}
	// Leaves 2,3 are stacked under login in generations 3 and 4.
	if fmt.Sprint(rep.Stacked) != "[2 3]" {
		t.Errorf("stacked leaves = %v, want [2 3]", rep.Stacked)
	}
	// The boundary at 4 between login/q3 and refresh/q3 is a merge barrier.
	if len(rep.Barriers) == 0 {
		t.Errorf("expected at least one layer barrier at leaf 4")
	}
}

// TestFixtureOverlapAcrossGenerations checks the same-purpose overlap lemma:
// login/q3 [0,4) and login/q4 [2,4) overlap on [2,4) by leaf reference, but
// they are different layers and are never merged into one span.
func TestFixtureOverlapAcrossGenerations(t *testing.T) {
	f, err := LoadFixture("../fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	sub := f.Submission()
	l3 := leafBitmap(filterLayer(sub, "login", 3), f.Limit())
	l4 := leafBitmap(filterLayer(sub, "login", 4), f.Limit())
	var overlap []int64
	for l := range l3 {
		if l3[l] && l4[l] {
			overlap = append(overlap, int64(l))
		}
	}
	if fmt.Sprint(overlap) != "[2 3]" {
		t.Fatalf("login/q3 ∩ login/q4 = %v, want [2 3]", overlap)
	}
	// Compression of both layers must keep them separate: two entries.
	ent := map[string][]bool{
		EntitlementKey("login", 3): l3,
		EntitlementKey("login", 4): l4,
	}
	compressed := CompressLog(ent, f.Limit())
	if len(compressed.Entries) != 2 {
		t.Fatalf("generations merged: %v", compressed.Entries)
	}
}

// TestFixtureRevocationByLeaf checks a revocation recorded against an
// original leaf number is resolved onto the compressed fixture segments.
func TestFixtureRevocationByLeaf(t *testing.T) {
	f, err := LoadFixture("../fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	sub := f.Submission()
	site := NewSite("site-b", sub, map[int64]int{3: 4, 5: 4})
	cov := site.ResolveCoverage("login", 3) // login/q3 was [0,4)
	// [0,3) is not itself aligned; its canonical decomposition is [0,2) [2,3).
	if spansToString(cov) != "[0,2) [2,3)" {
		t.Fatalf("login/q3 after revoking leaf 3 = %s, want [0,2) [2,3)", spansToString(cov))
	}
	covR := site.ResolveCoverage("refresh", 3) // refresh/q3 was [4,8)
	if spansToString(covR) != "[4,5) [6,8)" {
		t.Fatalf("refresh/q3 after revoking leaf 5 = %s, want [4,5) [6,8)", spansToString(covR))
	}
	// The same leaf 3 revocation also taints the login/q4 layer, which
	// covers [2,4): the leftover is [2,3).
	covL4 := site.ResolveCoverage("login", 4)
	if spansToString(covL4) != "[2,3)" {
		t.Fatalf("login/q4 after revoking leaf 3 = %s, want [2,3)", spansToString(covL4))
	}
}

func leafBitmap(entries []IssuanceEntry, limit int64) []bool {
	bm := make([]bool, limit)
	for _, e := range entries {
		for l := e.Span.Lo; l < e.Span.Hi && l < limit; l++ {
			bm[l] = true
		}
	}
	return bm
}

func findLayer(rep FixtureReport, purpose string, queue uint64) *LayerReport {
	for i := range rep.Layers {
		if rep.Layers[i].Purpose == purpose && rep.Layers[i].Queue == queue {
			return &rep.Layers[i]
		}
	}
	return nil
}

// TestTwoSitesAggregate models the task's two sites: site A keeps only a
// compressed interval for a layer, site B records a revocation by original
// leaf number. Aggregating merges their valid coverage while preserving
// aligned segments and never merging different purposes.
func TestTwoSitesAggregate(t *testing.T) {
	// Site A kept login/q1 as one compressed segment [0,8).
	siteA := NewSite("site-a", Submission{Entries: []IssuanceEntry{
		{Span: Span{Lo: 0, Hi: 8}, Purpose: "login", Queue: 1},
	}}, nil)
	// Site B has a shifted copy [4,12) and revokes original leaf 6.
	siteB := NewSite("site-b", Submission{Entries: []IssuanceEntry{
		{Span: Span{Lo: 4, Hi: 12}, Purpose: "login", Queue: 1},
	}}, map[int64]int{6: 3})
	got := Aggregate([]*Site{siteA, siteB}, "login", 1)
	// Union is [0,12) minus leaf 6. The robust check: the leaf set equals
	// [0,12) minus {6}, and every output span is aligned.
	want := make([]bool, 12)
	for i := range want {
		want[i] = true
	}
	want[6] = false
	if d := EqualLeafSets(LeafSetOf(got, 12), want); d != -1 {
		t.Fatalf("aggregate leaf set differs at %d: %s", d, spansToString(got))
	}
	for _, s := range got {
		if !s.Aligned() {
			t.Errorf("aggregate span %s unaligned", s)
		}
	}
}

// TestAggregateKeepsPurposesSeparate checks that aggregating two purposes
// never merges their spans even when the leaf ranges coincide.
func TestAggregateKeepsPurposesSeparate(t *testing.T) {
	a := NewSite("a", Submission{Entries: []IssuanceEntry{
		{Span: Span{Lo: 0, Hi: 4}, Purpose: "login", Queue: 1},
		{Span: Span{Lo: 0, Hi: 4}, Purpose: "refresh", Queue: 1},
	}}, nil)
	login := Aggregate([]*Site{a}, "login", 1)
	refresh := Aggregate([]*Site{a}, "refresh", 1)
	if spansToString(login) != "[0,4)" || spansToString(refresh) != "[0,4)" {
		t.Fatalf("login=%s refresh=%s, want both [0,4)", spansToString(login), spansToString(refresh))
	}
}
