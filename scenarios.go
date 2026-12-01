package fixture

import (
	"fmt"
	"time"
)

// SyntheticStep is the clock granularity used by the built-in scenarios.
const SyntheticStep = 15 * time.Minute

func mustSite(id string, retained []Purpose, compressed bool, sigs map[Era]SignatureStatus) SiteInfo {
	return SiteInfo{ID: id, Name: "synthetic-" + id, Retained: retained, CompressedOnly: compressed, Signatures: sigs}
}

// SmallWorld is a fully synthesized small fixture that exercises overlap,
// generation-skipped revocation, purpose entanglement, offline version binding
// and misacceptance. Everything is derived deterministically.
func SmallWorld() *World {
	const limit = 16
	clock := NewClock(SyntheticBase, SyntheticStep, 8)

	dir := Directory{Sites: []SiteInfo{
		mustSite("alpha", []Purpose{PurposeLogin, PurposeRefresh, PurposeDeleg}, false, map[Era]SignatureStatus{
			1: SignatureVerified, 2: SignatureVerified, 3: SignatureVerified, 4: SignatureVerified, 5: SignatureVerified,
		}),
		mustSite("beta", []Purpose{PurposeLogin, PurposeRefresh}, false, map[Era]SignatureStatus{
			3: SignatureVerified, 4: SignatureVerified,
		}),
		mustSite("gamma", []Purpose{PurposeDeleg}, true, map[Era]SignatureStatus{
			3: SignatureFailed,
		}),
	}}

	login := Tier{Purpose: PurposeLogin, Queue: 1}
	refresh := Tier{Purpose: PurposeRefresh, Queue: 1}
	loginQ2 := Tier{Purpose: PurposeLogin, Queue: 2}
	deleg := Tier{Purpose: PurposeDeleg, Queue: 1}

	issuance := IssuanceLog{Limit: limit, Spans: []KeyedSpan{
		// Base login coverage, verified at era 2.
		{Tier: login, Span: Span{0, 8}, Issued: 2, Site: "alpha"},
		// Legitimate same-tier reissue in era 4: overlaps [2,4).
		{Tier: login, Span: Span{2, 4}, Issued: 4, Site: "beta"},
		// Refresh coverage; a different purpose sharing ordinals with login.
		{Tier: refresh, Span: Span{4, 12}, Issued: 3, Site: "beta"},
		// Same purpose, newer queue generation: never merged with login@q1.
		{Tier: loginQ2, Span: Span{0, 4}, Issued: 3, Site: "alpha"},
		// Delegate coverage whose signature failed: cannot vouch for anything.
		{Tier: deleg, Span: Span{12, 16}, Issued: 3, Site: "gamma"},
	}}

	revocations := []Revocation{
		// Older generation: predates the era-4 reissue at ordinal 2, so it must
		// not revoke the reissued credential (隔代撤销).
		{Site: "alpha", Era: 1, Spans: []Span{{2, 3}}, Purposes: []Purpose{PurposeLogin}, Note: "pre-reissue"},
		// Scoped to refresh at a login-only ordinal: purpose entanglement.
		{Site: "beta", Era: 3, Spans: []Span{{2, 3}}, Purposes: []Purpose{PurposeRefresh}, Note: "refresh-only"},
		// In effect by the audit era: revokes login at ordinal 4.
		{Site: "alpha", Era: 5, Spans: []Span{{4, 5}}, Purposes: []Purpose{PurposeLogin}, Note: "post-snapshot"},
		// Future generation: not yet in effect at the audit point.
		{Site: "alpha", Era: 6, Spans: []Span{{0, 1}}, Purposes: []Purpose{PurposeLogin}, Note: "future"},
	}

	world := &World{
		Name:        "small-synthetic",
		Limit:       limit,
		AuditEra:    5,
		TTL:         4,
		SnapshotEra: 4,
		Terminal:    "terminal-offline-1",
		Clock:       clock,
		Directory:   dir,
		Issuance:    issuance,
		Revocations: revocations,
	}

	// The terminal consumes the batch at SnapshotEra and accepts all of it.
	// One item is a stale version (drift), one is from a failed-signature site.
	// One item per slot. Ordinal 3 is appended separately as a stale version.
	world.Batch = []SessionCredential{
		sessionItem(world, EntryKey{Index: 2, Purpose: PurposeLogin, Queue: 1}),
		sessionItem(world, EntryKey{Index: 4, Purpose: PurposeLogin, Queue: 1}),
		sessionItem(world, EntryKey{Index: 6, Purpose: PurposeLogin, Queue: 1}),
		sessionItem(world, EntryKey{Index: 8, Purpose: PurposeRefresh, Queue: 1}),
		sessionItem(world, EntryKey{Index: 1, Purpose: PurposeLogin, Queue: 2}),
		sessionItem(world, EntryKey{Index: 13, Purpose: PurposeDeleg, Queue: 1}),
		// Never issued: accepted offline anyway, so the audit must produce an
		// authenticated absence witness.
		sessionItem(world, EntryKey{Index: 9, Purpose: PurposeDeleg, Queue: 1}),
	}
	// Stale version at ordinal 3: the terminal kept the era-2 alpha issue even
	// though the era-4 beta reissue was in force at snapshot time.
	stale := Entry{Index: 3, Tier: login, Era: 2, Site: "alpha",
		Serial: stableSerial(EntryKey{Index: 3, Purpose: PurposeLogin, Queue: 1}, 2, "alpha")}
	world.Batch = append(world.Batch, SessionCredential{
		Key:      EntryKey{Index: 3, Purpose: PurposeLogin, Queue: 1},
		Span:     Span{3, 4},
		Site:     stale.Site,
		Era:      stale.Era,
		Serial:   stale.Serial,
		Version:  VersionOf(stale),
		Accepted: true,
	})

	// Confirmation uploaded after coming back online. All bindings use the
	// consumed versions except ordinal 3, which wrongly binds the reissue
	// (era 4 beta) instead of the era-2 version actually consumed.
	var bindings []ConsumedVersion
	for _, it := range world.Batch {
		if it.Key.Index == 3 && it.Key.Purpose == PurposeLogin && it.Key.Queue == 1 {
			reissue := Entry{Index: 3, Tier: login, Era: 4, Site: "beta",
				Serial: stableSerial(EntryKey{Index: 3, Purpose: PurposeLogin, Queue: 1}, 4, "beta")}
			bindings = append(bindings, VersionOf(reissue))
			continue
		}
		bindings = append(bindings, it.Version)
	}
	world.Confirm = Confirmation{Terminal: world.Terminal, UploadEra: 6, Bindings: bindings}
	return world
}

// sessionItem builds a batch item from the version in force at the snapshot.
func sessionItem(w *World, key EntryKey) SessionCredential {
	e, ok := LookupEntry(w.Issuance, key, w.SnapshotEra)
	if !ok {
		// Never issued: the version is still concrete so absence can be proven.
		e = Entry{Index: key.Index, Tier: key.Tier(), Era: w.SnapshotEra, Site: "unknown"}
	}
	return SessionCredential{
		Key:      key,
		Span:     Span{key.Index, key.Index + 1},
		Site:     e.Site,
		Era:      e.Era,
		Serial:   e.Serial,
		Version:  VersionOf(e),
		Accepted: true,
	}
}

// FixtureWorld turns the public fixture.json into a synthesized world. The
// fixture only provides span geometry, purpose and era; sites and signature
// status are synthesized here.
func FixtureWorld(fixture Fixture) (*World, error) {
	if err := fixture.Validate(); err != nil {
		return nil, err
	}
	clock := NewClock(SyntheticBase, SyntheticStep, 8)
	var spans []KeyedSpan
	maxHi := uint64(0)
	for i, sp := range fixture.Spans {
		for _, p := range fixture.Purposes[i] {
			spans = append(spans, KeyedSpan{
				Tier:   Tier{Purpose: Purpose(p), Queue: QueueEra(fixture.QueueAt(i))},
				Span:   Span{sp[0], sp[1]},
				Issued: Era(fixture.Eras[i]),
				Site:   "fixture-site",
			})
		}
		if sp[1] > maxHi {
			maxHi = sp[1]
		}
	}
	dir := Directory{Sites: []SiteInfo{
		mustSite("fixture-site", []Purpose{PurposeLogin, PurposeRefresh, PurposeDeleg}, true, map[Era]SignatureStatus{
			1: SignatureVerified, 2: SignatureVerified, 3: SignatureVerified, 4: SignatureVerified,
		}),
	}}
	return &World{
		Name:        "public-fixture",
		Limit:       maxHi,
		AuditEra:    4,
		TTL:         8,
		SnapshotEra: 4,
		Terminal:    "terminal-fixture",
		Clock:       clock,
		Directory:   dir,
		Issuance:    IssuanceLog{Limit: maxHi, Spans: spans},
	}, nil
}

// SparseWorld builds a deep, sparse universe with a single tiny revocation far
// from the origin. It is used to report the node cost of one incremental
// revocation at high depth.
func SparseWorld(depth uint) *World {
	if depth < 2 {
		depth = 2
	}
	if depth > 62 {
		depth = 62
	}
	limit := uint64(1) << depth
	clock := NewClock(SyntheticBase, SyntheticStep, 8)
	dir := Directory{Sites: []SiteInfo{
		mustSite("deep-site", []Purpose{PurposeLogin, PurposeRefresh}, false, map[Era]SignatureStatus{
			1: SignatureVerified,
		}),
	}}
	// Two distant single-ordinal credentials; everything else is unissued.
	hi := limit - 1
	issuance := IssuanceLog{Limit: limit, Spans: []KeyedSpan{
		{Tier: Tier{Purpose: PurposeLogin, Queue: 1}, Span: Span{0, 1}, Issued: 1, Site: "deep-site"},
		{Tier: Tier{Purpose: PurposeRefresh, Queue: 1}, Span: Span{hi, hi + 1}, Issued: 1, Site: "deep-site"},
	}}
	// One incremental revocation of a single high ordinal.
	return &World{
		Name:        fmt.Sprintf("sparse-depth-%d", depth),
		Limit:       limit,
		AuditEra:    2,
		TTL:         10,
		SnapshotEra: 1,
		Terminal:    "terminal-deep",
		Clock:       clock,
		Directory:   dir,
		Issuance:    issuance,
		Revocations: []Revocation{
			{Site: "deep-site", Era: 2, Spans: []Span{{hi, hi + 1}}, Purposes: []Purpose{PurposeRefresh}, Note: "sparse"},
		},
	}
}
