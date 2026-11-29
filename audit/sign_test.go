package audit

import (
	"testing"
)

// TestSynthKeysDeterministic checks key derivation is reproducible.
func TestSynthKeysDeterministic(t *testing.T) {
	a := SynthKeys("seed-x")
	b := SynthKeys("seed-x")
	if string(a.Offline) != string(b.Offline) || string(a.Upload) != string(b.Upload) {
		t.Fatal("SynthKeys is not deterministic")
	}
	if string(a.Offline) == string(a.Upload) {
		t.Fatal("offline and upload keys must differ")
	}
}

// TestSealsVerify checks the era seal chain verifies and that tampering is
// detected at the right era.
func TestSealsVerify(t *testing.T) {
	eras := []Era{{Seq: 0}, {Seq: 1}, {Seq: 2}, {Seq: 3}}
	counts := []int{3, 0, 5, 1} // era 1 is empty but still sealed
	priv := SynthPrivate("seed", "upload")
	pub := SynthKeys("seed").Upload
	seals, err := SealEras(eras, counts, priv)
	if err != nil {
		t.Fatal(err)
	}
	if bad := VerifySeals(seals, counts, pub); bad != -1 {
		t.Fatalf("chain broke at era %d", bad)
	}
	// Drop era 2: verification must fail at era 2 or later.
	dropped := append(append([]EraSeal{}, seals[:2]...), seals[3:]...)
	droppedCounts := []int{3, 0, 1}
	if bad := VerifySeals(dropped, droppedCounts, pub); bad == -1 {
		t.Fatal("dropped era not detected")
	}
	// Tamper with the artifact count of era 2: detected at era 2.
	tampered := append([]int{}, counts...)
	tampered[2] = 6
	if bad := VerifySeals(seals, tampered, pub); bad != 2 {
		t.Fatalf("tampered count detected at era %d, want 2", bad)
	}
	// A foreign key must not verify.
	foreign := SynthKeys("other").Upload
	if bad := VerifySeals(seals, counts, foreign); bad != 0 {
		t.Fatalf("foreign key accepted, or detected at era %d", bad)
	}
}

// TestCatalogSignatures checks synthesized directory entries verify and that
// a flipped signature status is caught.
func TestCatalogSignatures(t *testing.T) {
	priv := SynthPrivate("seed", "offline")
	pub := SynthKeys("seed").Offline
	entries := []CatalogEntry{
		{Path: "catalog/login/q1/000005/v1.cred", Size: 512, Mode: "0644", At: 100, Sig: SigVerified, Genre: GenreOffline},
		{Path: "catalog/refresh/q1/000006/v1.cred", Size: 513, Mode: "0644", At: 101, Sig: SigVerified, Genre: GenreUpload},
		{Path: "catalog/login/q1/000007/v1.cred", Size: 514, Mode: "0644", At: 102, Sig: SigBad, Genre: GenreOffline},
		{Path: "catalog/login/q1/000008/v1.cred", Size: 515, Mode: "0644", At: 103, Sig: SigMissing, Genre: GenreOffline},
	}
	sigs := SignCatalog(entries, priv)
	bad := VerifyCatalog(entries, pub, sigs)
	if len(bad) != 2 {
		t.Fatalf("bad entries = %v, want the SigBad and SigMissing paths", bad)
	}
	// Flipping a verified entry's content invalidates its signature.
	tampered := append([]CatalogEntry{}, entries...)
	tampered[0].Size = 999
	bad = VerifyCatalog(tampered, pub, sigs)
	found := false
	for _, p := range bad {
		if p == entries[0].Path {
			found = true
		}
	}
	if !found {
		t.Fatal("tampered catalog entry not detected")
	}
}

// TestGenerateProducesValidIndex checks synthetic scenario generation yields
// a structurally valid index whose acceptances all have sound witnesses when
// flagged.
func TestGenerateProducesValidIndex(t *testing.T) {
	cfg := Config{
		Name:              "gen",
		Seed:              7,
		IndexLimit:        256,
		Eras:              6,
		Purposes:          []string{"login", "refresh"},
		LeavesPerEra:      12,
		RenewalsPerEra:    4,
		RevocationsPerEra: 3,
		AcceptancesPerEra: 8,
		QueuePlan:         []QueueGen{{Gen: 1, StartEra: 0, EndEra: 3}, {Gen: 2, StartEra: 3}},
	}
	s, err := Generate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ix, err := BuildIndex(s)
	if err != nil {
		t.Fatalf("generated scenario invalid: %v", err)
	}
	// Every purpose's compressed coverage equals the leaf reference.
	for _, p := range ix.Purposes() {
		got := LeafSetOf(ix.Coverage(p), s.IndexLimit)
		if d := EqualLeafSets(got, ix.RefCoverage(p)); d != -1 {
			t.Fatalf("purpose %s coverage diverges from reference at %d", p, d)
		}
	}
	// Every finding must have a resolvable witness.
	for _, f := range ix.Findings() {
		if err := ix.VerifyWitness(f); err != nil {
			t.Fatalf("generated finding witness invalid: %v", err)
		}
	}
	// The snapshot's unproven ranges must be exactly the complement of the
	// coverage, per purpose.
	snap := ix.Snapshot()
	for p, cov := range snap.Coverage {
		un := snap.Unproven[p]
		covLeaves := LeafSetOf(cov, s.IndexLimit)
		unLeaves := LeafSetOf(un, s.IndexLimit)
		for l := int64(0); l < s.IndexLimit; l++ {
			if covLeaves[l] == unLeaves[l] {
				t.Fatalf("leaf %d is both/neither covered and unproven for %s", l, p)
			}
		}
	}
}
