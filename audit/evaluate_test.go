package audit

import (
	"testing"
)

// vchainScenario has one login lineage at leaf 5 with versions 1..3, sealed
// in eras 0, 1, 2. It is used to test renewal binding and offline
// consumption.
func vchainScenario() *Scenario {
	s := &Scenario{Name: "vchain", IndexLimit: 16, Eras: []Era{
		{Seq: 0}, {Seq: 1}, {Seq: 2}, {Seq: 3},
	}}
	s.Manifests = []Manifest{
		{Leaf: 5, Purpose: "login", Queue: 1, Era: 0, Version: 1, Sig: SigVerified},
		{Leaf: 5, Purpose: "login", Queue: 1, Era: 1, Version: 2, PrevVersion: 1, PrevEra: 0, Sig: SigVerified},
		{Leaf: 5, Purpose: "login", Queue: 1, Era: 2, Version: 3, PrevVersion: 2, PrevEra: 1, Sig: SigVerified},
	}
	return s
}

func vref(v uint64) *VersionRef {
	return &VersionRef{Leaf: 5, Purpose: "login", Queue: 1, Version: v}
}

// TestRenewalChainWitness checks each finding's witness resolves back to
// genesis through the renewal chain.
func TestRenewalChainWitness(t *testing.T) {
	ix := mustIndex(t, vchainScenario())
	w := ix.ancestorWitness(ix.Version(5, "login", 1, 3))
	if len(w) != 3 {
		t.Fatalf("ancestor chain length = %d, want 3", len(w))
	}
	for i, want := range []uint64{3, 2, 1} {
		if w[i].Version != want || w[i].Leaf != 5 {
			t.Errorf("ancestor[%d] = %s, want v%d", i, w[i], want)
		}
		if ix.Lookup(w[i]) == nil {
			t.Errorf("ancestor[%d] %s does not resolve", i, w[i])
		}
	}
}

// TestOfflineSecondConfirmBindsConsumedVersion is the core offline test: the
// client consumed v1 offline, then uploads a confirmation of v2 that binds
// v1. That is valid. If no second confirmation existed, or it bound the
// wrong version, the audit must flag it.
func TestOfflineSecondConfirmBindsConsumedVersion(t *testing.T) {
	// Valid: v1 consumed offline at era 0; v2 confirmed at era 1 binding v1.
	s := vchainScenario()
	s.Acceptances = []Acceptance{
		{ID: "offline-v1", Leaf: 5, Purpose: "login", Queue: 1, Version: 1, Era: 0, At: 10, Offline: true},
		{ID: "confirm-v2", Leaf: 5, Purpose: "login", Queue: 1, Version: 2, Era: 1, At: 20,
			Binds: vref(1), SecondConfirm: true},
	}
	ix := mustIndex(t, s)
	if fs := ix.Findings(); len(fs) != 0 {
		t.Fatalf("valid offline+confirm produced findings: %v", fs)
	}
}

func TestOfflineSecondConfirmWithoutBinding(t *testing.T) {
	s := vchainScenario()
	s.Acceptances = []Acceptance{
		{ID: "confirm-v2", Leaf: 5, Purpose: "login", Queue: 1, Version: 2, Era: 1, At: 20,
			SecondConfirm: true},
	}
	ix := mustIndex(t, s)
	fs := ix.Findings()
	if len(fs) != 1 {
		t.Fatalf("findings = %v, want exactly one", fs)
	}
	if fs[0].Kind != RejectUnboundVersion {
		t.Fatalf("kind = %s, want %s", fs[0].Kind, RejectUnboundVersion)
	}
	if err := ix.VerifyWitness(fs[0]); err != nil {
		t.Fatalf("witness invalid: %v", err)
	}
}

func TestOfflineSecondConfirmBindsWrongVersion(t *testing.T) {
	// v1 was consumed; the confirmation of v2 claims it bound v3 (forward),
	// which is impossible; or it binds v2 itself. Either is a mismatch.
	for _, bind := range []uint64{2, 3, 9} {
		s := vchainScenario()
		s.Acceptances = []Acceptance{
			{ID: "offline-v1", Leaf: 5, Purpose: "login", Queue: 1, Version: 1, Era: 0, At: 10, Offline: true},
			{ID: "confirm", Leaf: 5, Purpose: "login", Queue: 1, Version: 2, Era: 1, At: 20,
				Binds: vref(bind), SecondConfirm: true},
		}
		ix := mustIndex(t, s)
		fs := ix.Findings()
		if len(fs) != 1 || fs[0].Kind != RejectVersionMismatch {
			t.Fatalf("bind v%d: findings = %v, want one %s", bind, fs, RejectVersionMismatch)
		}
		if fs[0].BoundRef == "" {
			t.Errorf("bind v%d: finding does not record the bad bound ref", bind)
		}
	}
}

func TestOfflineSecondConfirmBindsUnconsumedVersion(t *testing.T) {
	// v2 is confirmed binding v1, but v1 was never consumed offline.
	s := vchainScenario()
	s.Acceptances = []Acceptance{
		{ID: "confirm", Leaf: 5, Purpose: "login", Queue: 1, Version: 2, Era: 1, At: 20,
			Binds: vref(1), SecondConfirm: true},
	}
	ix := mustIndex(t, s)
	fs := ix.Findings()
	if len(fs) != 1 || fs[0].Kind != RejectVersionMismatch {
		t.Fatalf("findings = %v, want one %s", fs, RejectVersionMismatch)
	}
}

func TestDoubleConsumption(t *testing.T) {
	// v1 is consumed offline twice; a confirmation binding it is suspicious.
	s := vchainScenario()
	s.Acceptances = []Acceptance{
		{ID: "off-1", Leaf: 5, Purpose: "login", Queue: 1, Version: 1, Era: 0, At: 10, Offline: true},
		{ID: "off-2", Leaf: 5, Purpose: "login", Queue: 1, Version: 1, Era: 0, At: 11, Offline: true},
		{ID: "confirm", Leaf: 5, Purpose: "login", Queue: 1, Version: 2, Era: 1, At: 20,
			Binds: vref(1), SecondConfirm: true},
	}
	ix := mustIndex(t, s)
	fs := ix.Findings()
	if len(fs) != 1 || fs[0].Kind != RejectDoubleConsumption {
		t.Fatalf("findings = %v, want one %s", fs, RejectDoubleConsumption)
	}
}

// TestRevokedAcceptanceRejected checks an acceptance after a revocation is a
// false accept with a witness naming the revoking-era landmark.
func TestRevokedAcceptanceRejected(t *testing.T) {
	s := vchainScenario()
	s.Revocations = []RevocationRecord{{Leaf: 5, Era: 1, At: 15, By: "site-b"}}
	s.Acceptances = []Acceptance{
		{ID: "stale", Leaf: 5, Purpose: "login", Queue: 1, Version: 2, Era: 2, At: 30, Offline: false},
	}
	ix := mustIndex(t, s)
	fs := ix.Findings()
	if len(fs) != 1 || fs[0].Kind != RejectRevoked {
		t.Fatalf("findings = %v, want one %s", fs, RejectRevoked)
	}
	if fs[0].RevokedIn != 1 {
		t.Errorf("revoked_in = %d, want 1", fs[0].RevokedIn)
	}
	if err := ix.VerifyWitness(fs[0]); err != nil {
		t.Fatalf("witness invalid: %v", err)
	}
	// The revoking-era landmark at the leaf is the earliest version sealed at
	// or after era 1, i.e. v2. It must appear somewhere in the witness.
	rev := ix.revokingLandmark(5, 1)
	if rev == nil || rev.Version != 2 {
		t.Fatalf("revoking landmark = %v, want v2", rev)
	}
	if !containsRef(fs[0].Witness, rev.Ref()) {
		t.Errorf("witness %v does not contain revoking landmark %s", fs[0].Witness, rev.Ref())
	}
	// An acceptance before the revocation is fine.
	if _, revoked := ix.RevokedAt(5, 0); revoked {
		t.Error("leaf 5 must not be revoked as of era 0")
	}
}

// TestWrongEraRejected checks an acceptance presented before the layer was
// sealed is rejected with the leaf witness.
func TestWrongEraRejected(t *testing.T) {
	s := vchainScenario()
	s.Acceptances = []Acceptance{
		{ID: "future", Leaf: 5, Purpose: "login", Queue: 1, Version: 3, Era: 0, At: 5},
	}
	ix := mustIndex(t, s)
	fs := ix.Findings()
	if len(fs) != 1 || fs[0].Kind != RejectWrongEra {
		t.Fatalf("findings = %v, want one %s", fs, RejectWrongEra)
	}
	if err := ix.VerifyWitness(fs[0]); err != nil {
		t.Fatalf("witness invalid: %v", err)
	}
}

// TestPurposeMismatchRejected checks an acceptance naming a purpose whose
// layer does not exist at the leaf is flagged and points at the real layer.
func TestPurposeMismatchRejected(t *testing.T) {
	s := vchainScenario()
	s.Manifests = append(s.Manifests, Manifest{
		Leaf: 5, Purpose: "refresh", Queue: 1, Era: 0, Version: 1, Sig: SigVerified,
	})
	s.Acceptances = []Acceptance{
		{ID: "wrong-purpose", Leaf: 5, Purpose: "refresh", Queue: 2, Version: 1, Era: 0, At: 5},
	}
	ix := mustIndex(t, s)
	fs := ix.Findings()
	if len(fs) != 1 || fs[0].Kind != RejectPurposeMismatch {
		t.Fatalf("findings = %v, want one %s", fs, RejectPurposeMismatch)
	}
	if err := ix.VerifyWitness(fs[0]); err != nil {
		t.Fatalf("witness invalid: %v", err)
	}
}

// TestBadSignatureRejected checks an acceptance of an unverified signature.
func TestBadSignatureRejected(t *testing.T) {
	s := vchainScenario()
	s.Manifests[1].Sig = SigBad
	s.Acceptances = []Acceptance{
		{ID: "badsig", Leaf: 5, Purpose: "login", Queue: 1, Version: 2, Era: 1, At: 20},
	}
	ix := mustIndex(t, s)
	fs := ix.Findings()
	if len(fs) != 1 || fs[0].Kind != RejectBadSignature {
		t.Fatalf("findings = %v, want one %s", fs, RejectBadSignature)
	}
}

// TestChainInvariants checks BuildIndex rejects malformed lineages.
func TestChainInvariants(t *testing.T) {
	bad := []*Scenario{
		{Name: "gap", IndexLimit: 8, Eras: []Era{{}, {}}, Manifests: []Manifest{
			{Leaf: 1, Purpose: "p", Queue: 1, Era: 0, Version: 1},
			{Leaf: 1, Purpose: "p", Queue: 1, Era: 1, Version: 3, PrevVersion: 2, PrevEra: 0},
		}},
		{Name: "no-genesis", IndexLimit: 8, Eras: []Era{{}}, Manifests: []Manifest{
			{Leaf: 1, Purpose: "p", Queue: 1, Era: 0, Version: 2, PrevVersion: 1},
		}},
		{Name: "back-in-time", IndexLimit: 8, Eras: []Era{{}, {}}, Manifests: []Manifest{
			{Leaf: 1, Purpose: "p", Queue: 1, Era: 1, Version: 1},
			{Leaf: 1, Purpose: "p", Queue: 1, Era: 0, Version: 2, PrevVersion: 1, PrevEra: 1},
		}},
	}
	for _, s := range bad {
		if _, err := BuildIndex(s); err == nil {
			t.Errorf("scenario %s was accepted, want error", s.Name)
		}
	}
}
