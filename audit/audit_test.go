package audit

import (
	"testing"
)

// tinyScenario is a hand-built scenario small enough to check every leaf by
// hand. Geometry:
//
//	leaves:    0 1 2 3 4 5 6 7
//	login:     L L L L . . . .   (layers at 0..3)
//	refresh:   . . . . R R R R   (layers at 4..7)
//
// Revocations: leaf 1 revoked in era 1, leaf 6 revoked in era 2.
// Manifest 2 also exists under refresh at leaf 2 (purpose entanglement:
// the same leaf number carries two different layers).
func tinyScenario() *Scenario {
	s := &Scenario{
		Name:       "tiny",
		IndexLimit: 8,
		Eras: []Era{
			{Seq: 0, Prev: "", SealedAt: 100},
			{Seq: 1, Prev: "a", SealedAt: 200},
			{Seq: 2, Prev: "ab", SealedAt: 300},
		},
	}
	for l := int64(0); l < 4; l++ {
		s.Manifests = append(s.Manifests, Manifest{
			Leaf: l, Purpose: "login", Queue: 1, Era: 0, Version: 1,
			Sig: SigVerified, At: 100,
		})
	}
	for l := int64(4); l < 8; l++ {
		s.Manifests = append(s.Manifests, Manifest{
			Leaf: l, Purpose: "refresh", Queue: 1, Era: 0, Version: 1,
			Sig: SigVerified, At: 100,
		})
	}
	// Same leaf 2, different purpose: must never merge with login@2.
	s.Manifests = append(s.Manifests, Manifest{
		Leaf: 2, Purpose: "refresh", Queue: 1, Era: 0, Version: 1,
		Sig: SigVerified, At: 100,
	})
	s.Revocations = []RevocationRecord{
		{Leaf: 1, Era: 1, At: 200, By: "site-a"},
		{Leaf: 6, Era: 2, At: 300, By: "site-b"},
	}
	return s
}

func mustIndex(t *testing.T, s *Scenario) *Index {
	t.Helper()
	ix, err := BuildIndex(s)
	if err != nil {
		t.Fatalf("BuildIndex: %v", err)
	}
	return ix
}

// spansToString renders coverage for readable assertions.
func spansToString(spans []Span) string {
	out := ""
	for i, s := range spans {
		if i > 0 {
			out += " "
		}
		out += s.String()
	}
	return out
}

// TestSpanDecompose checks the canonical decomposition is minimal, aligned
// and exact for a range of small intervals.
func TestSpanDecompose(t *testing.T) {
	cases := []struct {
		lo, hi int64
		want   string
	}{
		{0, 1, "[0,1)"},
		{0, 8, "[0,8)"},
		{2, 4, "[2,4)"},
		{1, 8, "[1,2) [2,4) [4,8)"},
		{3, 13, "[3,4) [4,8) [8,12) [12,13)"},
		{5, 5, ""},
	}
	for _, c := range cases {
		got := Decompose(c.lo, c.hi)
		if spansToString(got) != c.want {
			t.Errorf("Decompose(%d,%d) = %q, want %q", c.lo, c.hi, spansToString(got), c.want)
		}
		for _, s := range got {
			if !s.Aligned() {
				t.Fatalf("Decompose(%d,%d) produced unaligned %s", c.lo, c.hi, s)
			}
		}
		// Exactness: leaf coverage must equal the input range.
		cover := LeafSetOf(got, c.hi+4)
		for l := int64(0); l < int64(len(cover)); l++ {
			want := l >= c.lo && l < c.hi
			if cover[l] != want {
				t.Fatalf("Decompose(%d,%d) leaf %d cover=%v want=%v", c.lo, c.hi, l, cover[l], want)
			}
		}
	}
}

// TestMaximalCoverCompression checks the compression rule: complete adjacent
// entitled leaves merge upward only into aligned segments, and the leaf set
// is preserved exactly.
func TestMaximalCoverCompression(t *testing.T) {
	all := func(n int64) []bool {
		b := make([]bool, n)
		for i := range b {
			b[i] = true
		}
		return b
	}
	cases := []struct {
		entitled []bool
		want     string
	}{
		{all(1), "[0,1)"},
		{all(2), "[0,2)"},
		{all(3), "[0,2) [2,3)"},
		{all(4), "[0,4)"},
		{all(7), "[0,4) [4,6) [6,7)"},
		{[]bool{true, false, true, true}, "[0,1) [2,4)"},
		{[]bool{false, true, true, true}, "[1,2) [2,4)"},
	}
	for i, c := range cases {
		got := MaximalCover(c.entitled, 0)
		if spansToString(got) != c.want {
			t.Errorf("case %d MaximalCover = %q want %q", i, spansToString(got), c.want)
		}
		for _, s := range got {
			if !s.Aligned() {
				t.Errorf("case %d produced unaligned %s", i, s)
			}
		}
		cover := LeafSetOf(got, int64(len(c.entitled)))
		if d := EqualLeafSets(cover, c.entitled); d != -1 {
			t.Errorf("case %d leaf set differs at %d", i, d)
		}
	}
}

// TestCoverageMatchesLeafReference checks the compressed coverage agrees
// leaf-by-leaf with the straightforward reference walk.
func TestCoverageMatchesLeafReference(t *testing.T) {
	ix := mustIndex(t, tinyScenario())
	for _, purpose := range ix.Purposes() {
		got := LeafSetOf(ix.Coverage(purpose), ix.Scenario.IndexLimit)
		want := ix.RefCoverage(purpose)
		if d := EqualLeafSets(got, want); d != -1 {
			t.Fatalf("purpose %s coverage differs from reference at leaf %d\ngot=%s want=%v",
				purpose, d, spansToString(ix.Coverage(purpose)), leafList(want))
		}
	}
	// Explicit expectations for the tiny geometry.
	login := ix.Coverage("login")
	if spansToString(login) != "[0,1) [2,4)" {
		t.Errorf("login coverage = %s, want [0,1) [2,4)", spansToString(login))
	}
	refresh := ix.Coverage("refresh")
	if spansToString(refresh) != "[2,3) [4,6) [7,8)" {
		t.Errorf("refresh coverage = %s, want [2,3) [4,6) [7,8)", spansToString(refresh))
	}
}

// TestUnprovenRanges checks the unproven complement is exact and aligned.
func TestUnprovenRanges(t *testing.T) {
	ix := mustIndex(t, tinyScenario())
	loginUnproven := ix.Unproven("login", ix.Coverage("login"))
	if spansToString(loginUnproven) != "[1,2) [4,8)" {
		t.Errorf("login unproven = %s, want [1,2) [4,8)", spansToString(loginUnproven))
	}
	refreshUnproven := ix.Unproven("refresh", ix.Coverage("refresh"))
	if spansToString(refreshUnproven) != "[0,2) [3,4) [6,7)" {
		t.Errorf("refresh unproven = %s, want [0,2) [3,4) [6,7)", spansToString(refreshUnproven))
	}
	for _, s := range append(loginUnproven, refreshUnproven...) {
		if !s.Aligned() {
			t.Errorf("unproven %s is not aligned", s)
		}
	}
}

func leafList(bm []bool) []int64 {
	var out []int64
	for i, v := range bm {
		if v {
			out = append(out, int64(i))
		}
	}
	return out
}

// TestPurposeEntanglement checks that the same leaf under two purposes is
// not conflated: login@2 is covered, refresh@2 is covered, but the two
// layers never merge into one segment.
func TestPurposeEntanglement(t *testing.T) {
	ix := mustIndex(t, tinyScenario())
	if m := ix.Version(2, "login", 1, 1); m == nil {
		t.Fatal("login@2 v1 missing")
	}
	if m := ix.Version(2, "refresh", 1, 1); m == nil {
		t.Fatal("refresh@2 v1 missing")
	}
	// The lineages are separate: revoking login@2 must not touch refresh@2
	// version numbering.
	if login := ix.Chain(2, "login", 1); len(login) != 1 {
		t.Errorf("login@2 chain length = %d, want 1", len(login))
	}
	if refresh := ix.Chain(2, "refresh", 1); len(refresh) != 1 {
		t.Errorf("refresh@2 chain length = %d, want 1", len(refresh))
	}
}

// TestInheritedRevocation checks a revocation recorded at one site against
// an original leaf number taints the compressed segment kept elsewhere.
func TestInheritedRevocation(t *testing.T) {
	ix := mustIndex(t, tinyScenario())
	// Site A kept only the compressed login segment [0,4); site B records a
	// revocation of leaf 1.
	sub := Submission{Entries: []IssuanceEntry{
		{Span: Span{Lo: 0, Hi: 4}, Purpose: "login", Queue: 1},
	}}
	rev := map[int64]int{1: 1}
	site := NewSite("site-a", sub, rev)
	cov := site.ResolveCoverage("login", 1)
	if spansToString(cov) != "[0,1) [2,4)" {
		t.Fatalf("resolved coverage = %s, want [0,1) [2,4)", spansToString(cov))
	}
	// The fully compressed log plus revocation must equal the index's own
	// valid coverage after applying the same revocation.
	want := LeafSetOf(ix.Coverage("login"), ix.Scenario.IndexLimit)
	got := LeafSetOf(cov, ix.Scenario.IndexLimit)
	if d := EqualLeafSets(got, want); d != -1 {
		t.Fatalf("resolved coverage differs at leaf %d", d)
	}
}

// TestSubmissionValidation checks aligned-segment enforcement.
func TestSubmissionValidation(t *testing.T) {
	good := Submission{Entries: []IssuanceEntry{
		{Span: Span{Lo: 0, Hi: 4}, Purpose: "login", Queue: 1},
		{Span: Span{Lo: 4, Hi: 8}, Purpose: "refresh", Queue: 1},
	}}
	if err := ValidateSubmission(good, 8); err != nil {
		t.Fatalf("good submission rejected: %v", err)
	}
	bad := []Submission{
		{Entries: []IssuanceEntry{{Span: Span{Lo: 0, Hi: 3}, Purpose: "login", Queue: 1}}},
		{Entries: []IssuanceEntry{{Span: Span{Lo: 2, Hi: 6}, Purpose: "login", Queue: 1}}},
		{Entries: []IssuanceEntry{{Span: Span{Lo: 0, Hi: 16}, Purpose: "login", Queue: 1}}},
		{Entries: []IssuanceEntry{{Span: Span{Lo: 0, Hi: 4}, Purpose: "", Queue: 1}}},
	}
	for i, b := range bad {
		if err := ValidateSubmission(b, 8); err == nil {
			t.Errorf("bad submission %d accepted", i)
		}
	}
}

// TestCompressLogRespectsLayerBoundaries checks compression merges adjacent
// complete segments only within one (purpose, queue) layer.
func TestCompressLogRespectsLayerBoundaries(t *testing.T) {
	// Purpose login has leaves 0..3, purpose refresh has leaves 4..7.
	login := make([]bool, 8)
	refresh := make([]bool, 8)
	for l := int64(0); l < 4; l++ {
		login[l] = true
	}
	for l := int64(4); l < 8; l++ {
		refresh[l] = true
	}
	ent := map[string][]bool{
		EntitlementKey("login", 1):   login,
		EntitlementKey("refresh", 1): refresh,
	}
	sub := CompressLog(ent, 8)
	if len(sub.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %d: %v", len(sub.Entries), sub.Entries)
	}
	if err := ValidateSubmission(sub, 8); err != nil {
		t.Fatalf("compressed log invalid: %v", err)
	}
	for _, e := range sub.Entries {
		if e.Purpose == "login" && e.Span != (Span{Lo: 0, Hi: 4}) {
			t.Errorf("login span = %s, want [0,4)", e.Span)
		}
		if e.Purpose == "refresh" && e.Span != (Span{Lo: 4, Hi: 8}) {
			t.Errorf("refresh span = %s, want [4,8)", e.Span)
		}
	}
	// Same leaves under one purpose but two queue generations must not merge.
	ent2 := map[string][]bool{
		EntitlementKey("login", 1): login,
		EntitlementKey("login", 2): login,
	}
	sub2 := CompressLog(ent2, 8)
	if len(sub2.Entries) != 2 {
		t.Fatalf("queue generations merged: %v", sub2.Entries)
	}
}
