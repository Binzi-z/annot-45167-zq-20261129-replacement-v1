package audit

import (
	"fmt"
	"math/rand"
	"strconv"
	"testing"
)

// randomScenario builds a small random but structurally valid scenario with
// several lineages, queue generations, revocations and acceptances.
func randomScenario(rng *rand.Rand) *Scenario {
	const limit = 64
	const nEras = 5
	s := &Scenario{Name: "rand", IndexLimit: limit}
	for i := 0; i < nEras; i++ {
		s.Eras = append(s.Eras, Era{Seq: uint64(i)})
	}
	purposes := []string{"login", "refresh", "rotate"}
	// Per (leaf,purpose,queue) lineage version counters and last era.
	type key struct {
		leaf    int64
		purpose string
		queue   uint64
	}
	lastVer := map[key]uint64{}
	lastEra := map[key]int{}
	for era := 0; era < nEras; era++ {
		for k := 0; k < 10; k++ {
			kk := key{
				leaf:    int64(rng.Intn(limit)),
				purpose: purposes[rng.Intn(len(purposes))],
				queue:   uint64(1 + rng.Intn(2)),
			}
			v := lastVer[kk] + 1
			m := Manifest{
				Leaf: kk.leaf, Purpose: kk.purpose, Queue: kk.queue, Era: era,
				Version: v, Sig: SigVerified,
			}
			if v > 1 {
				m.PrevVersion = v - 1
				m.PrevEra = lastEra[kk]
			}
			s.Manifests = append(s.Manifests, m)
			lastVer[kk] = v
			lastEra[kk] = era
		}
		for k := 0; k < 2; k++ {
			s.Revocations = append(s.Revocations, RevocationRecord{
				Leaf: int64(rng.Intn(limit)), Era: era,
			})
		}
	}
	for i := 0; i < 20; i++ {
		m := s.Manifests[rng.Intn(len(s.Manifests))]
		a := Acceptance{ID: fmt.Sprint("a", i), Leaf: m.Leaf, Purpose: m.Purpose,
			Queue: m.Queue, Version: m.Version, Era: m.Era}
		s.Acceptances = append(s.Acceptances, a)
	}
	return s
}

// TestRandomCoverageMatchesReference cross-checks compressed coverage against
// the per-leaf reference on many random scenarios.
func TestRandomCoverageMatchesReference(t *testing.T) {
	for seed := int64(0); seed < 300; seed++ {
		rng := rand.New(rand.NewSource(seed))
		s := randomScenario(rng)
		ix, err := BuildIndex(s)
		if err != nil {
			t.Fatalf("seed %d: %v", seed, err)
		}
		for _, p := range ix.Purposes() {
			got := LeafSetOf(ix.Coverage(p), s.IndexLimit)
			want := ix.RefCoverage(p)
			if d := EqualLeafSets(got, want); d != -1 {
				t.Fatalf("seed %d purpose %s: coverage differs at leaf %d", seed, p, d)
			}
			// Unproven must be the exact complement.
			un := LeafSetOf(ix.Unproven(p, ix.Coverage(p)), s.IndexLimit)
			for l := int64(0); l < s.IndexLimit; l++ {
				if got[l] == un[l] {
					t.Fatalf("seed %d purpose %s leaf %d: covered==unproven", seed, p, l)
				}
			}
			// Every coverage span is a legal aligned binary segment.
			for _, sp := range ix.Coverage(p) {
				if !sp.Aligned() {
					t.Fatalf("seed %d purpose %s: unaligned coverage %s", seed, p, sp)
				}
			}
			// Minimality: no two adjacent coverage spans merge into a legal
			// aligned segment (otherwise the cover was not maximal).
			cov := ix.Coverage(p)
			for i := 0; i+1 < len(cov); i++ {
				a, b := cov[i], cov[i+1]
				if a.Hi == b.Lo {
					u := Span{Lo: a.Lo, Hi: b.Hi}
					if u.Aligned() {
						t.Fatalf("seed %d purpose %s: %s and %s should have merged into %s", seed, p, a, b, u)
					}
				}
			}
		}
		// Every finding's witness must resolve.
		for _, f := range ix.Findings() {
			if err := ix.VerifyWitness(f); err != nil {
				t.Fatalf("seed %d: %v", seed, err)
			}
		}
	}
}

// TestRandomSubmissionValidAndExact checks that compressing random
// entitlements yields a valid log whose expansion reproduces the input.
func TestRandomSubmissionValidAndExact(t *testing.T) {
	const limit = 128
	for seed := int64(0); seed < 100; seed++ {
		rng := rand.New(rand.NewSource(seed))
		entries := map[string][]bool{}
		for _, p := range []string{"login", "refresh"} {
			for q := uint64(1); q <= 2; q++ {
				bm := make([]bool, limit)
				for i := range bm {
					bm[i] = rng.Intn(3) != 0
				}
				entries[EntitlementKey(p, q)] = bm
			}
		}
		sub := CompressLog(entries, limit)
		if err := ValidateSubmission(sub, limit); err != nil {
			t.Fatalf("seed %d: compressed log invalid: %v", seed, err)
		}
		// No two entries of the same layer overlap (each layer's spans are
		// disjoint and canonical).
		for _, line := range RefOverlaps(sub) {
			t.Fatalf("seed %d: %s", seed, line)
		}
		// Expanding each layer's compressed entries must reproduce the
		// original entitlement bitmap exactly.
		for key, want := range entries {
			i := 0
			for i < len(key) && key[i] != '|' {
				i++
			}
			p := key[:i]
			q, err := strconv.ParseUint(key[i+1:], 10, 64)
			if err != nil {
				t.Fatalf("bad key %q: %v", key, err)
			}
			bm := make([]bool, limit)
			for _, e := range sub.Entries {
				if e.Purpose != p || e.Queue != q {
					continue
				}
				for l := e.Span.Lo; l < e.Span.Hi && l < limit; l++ {
					bm[l] = true
				}
			}
			if d := EqualLeafSets(bm, want); d != -1 {
				t.Fatalf("seed %d key %s: expansion differs at leaf %d", seed, key, d)
			}
		}
	}
}
