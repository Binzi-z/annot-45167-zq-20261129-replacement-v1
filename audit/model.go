package audit

import (
	"fmt"
	"sort"
)

// SigStatus is the synthesized result of signature verification for a
// directory artifact. It is never read from the filesystem; the whole
// inventory (paths, times, this status) is synthetic.
type SigStatus string

const (
	SigVerified SigStatus = "verified"
	SigBad      SigStatus = "bad"
	SigMissing  SigStatus = "missing"
)

// genesisVersion is the only version without a renewal predecessor.
const genesisVersion uint64 = 1

// Manifest is one issued credential layer. The version lineage is keyed by
// purpose+queue+leaf; the same leaf number under a different purpose is a
// different layer and its versions must never be conflated.
type Manifest struct {
	Leaf     int64     `json:"leaf"`
	Purpose  string    `json:"purpose"`
	Queue    uint64    `json:"queue"`
	Era      int       `json:"era"`
	Version  uint64    `json:"version"`
	Artifact string    `json:"artifact"`
	Sig      SigStatus `json:"sig"`
	At       int64     `json:"at"` // synthesized sealing time, epoch seconds

	// PrevVersion is 0 for genesis (version 1). Every later version names
	// its immediate predecessor; PrevEra is the era of that predecessor.
	PrevVersion uint64 `json:"prev_version"`
	PrevEra     int    `json:"prev_era"`
}

// VersionRef identifies one exact version of one commitment layer.
type VersionRef struct {
	Leaf    int64  `json:"leaf"`
	Purpose string `json:"purpose"`
	Queue   uint64 `json:"queue"`
	Version uint64 `json:"version"`
}

func (v VersionRef) String() string {
	return fmt.Sprintf("%s/q%d@%d:v%d", v.Purpose, v.Queue, v.Leaf, v.Version)
}

// LandmarkRef names a landmark by its full identity: purpose, queue, leaf,
// era and version. An auditor can re-look it up and re-hash it from the
// public era sequence.
type LandmarkRef struct {
	Leaf    int64  `json:"leaf"`
	Purpose string `json:"purpose"`
	Queue   uint64 `json:"queue"`
	Era     int    `json:"era"`
	Version uint64 `json:"version"`
}

func (r LandmarkRef) String() string {
	return fmt.Sprintf("%s/q%d@%d:e%d:v%d", r.Purpose, r.Queue, r.Leaf, r.Era, r.Version)
}

// Ref returns the exact landmark reference for this manifest.
func (m *Manifest) Ref() LandmarkRef {
	return LandmarkRef{
		Leaf:    m.Leaf,
		Purpose: m.Purpose,
		Queue:   m.Queue,
		Era:     m.Era,
		Version: m.Version,
	}
}

func (m *Manifest) versionRef() VersionRef {
	return VersionRef{Leaf: m.Leaf, Purpose: m.Purpose, Queue: m.Queue, Version: m.Version}
}

// lineageKey groups versions of one commitment layer. Purpose and queue are
// part of the key: a leaf reused under another purpose is a separate layer.
func lineageKey(leaf int64, purpose string, queue uint64) string {
	return fmt.Sprintf("%s|%d|%d", purpose, queue, leaf)
}

func (m *Manifest) lineageKey() string { return lineageKey(m.Leaf, m.Purpose, m.Queue) }

// Era is one independently committed interval. Every era, even an empty one,
// seals a manifest, so the artifact count and version lineage are public.
type Era struct {
	Seq      uint64 `json:"seq"`
	Prev     string `json:"prev"` // synthesized parent commitment (hex)
	SealedAt int64  `json:"sealed_at"`
}

// RevocationRecord is written by some site and refers to the ORIGINAL leaf
// number, not to a compressed segment. The audit must resolve it back onto
// whatever compressed spans cover that leaf.
type RevocationRecord struct {
	Leaf int64  `json:"leaf"`
	Era  int    `json:"era"` // era in which the revocation took effect
	At   int64  `json:"at"`
	By   string `json:"by"`
}

// Acceptance is one credential presentation that the verifier ACCEPTED. The
// audit re-checks it; an invalid acceptance is a false accept and yields a
// finding with a witness.
type Acceptance struct {
	ID      string `json:"id"`
	Leaf    int64  `json:"leaf"`
	Purpose string `json:"purpose"`
	Queue   uint64 `json:"queue"`
	Version uint64 `json:"version"`
	Era     int    `json:"era"`
	At      int64  `json:"at"`
	// Binds is the earlier version the client says it actually consumed
	// offline. An upload-after-offline second confirmation must bind it.
	Binds   *VersionRef `json:"binds,omitempty"`
	Offline bool        `json:"offline"`
	// SecondConfirm marks a record uploaded after an offline completion.
	SecondConfirm bool `json:"second_confirm"`
}

func (a Acceptance) ref() VersionRef {
	return VersionRef{Leaf: a.Leaf, Purpose: a.Purpose, Queue: a.Queue, Version: a.Version}
}

// Genre identifies which site produced a catalog entry or acceptance.
type Genre string

const (
	GenreOffline Genre = "offline"
	GenreUpload  Genre = "upload"
)

// CatalogEntry is a synthesized directory entry: the on-disk inventory is
// not read, it is generated. Signature verification is a synthesized status.
type CatalogEntry struct {
	Path  string    `json:"path"`
	Size  int64     `json:"size"`
	Mode  string    `json:"mode"`
	At    int64     `json:"at"`
	Sig   SigStatus `json:"sig"`
	Genre Genre     `json:"genre"`
}

// Scenario is the complete synthetic input: directory inventory, era chain,
// credential layers, revocation registry and observed acceptances.
type Scenario struct {
	Name        string             `json:"name"`
	Eras        []Era              `json:"eras"`
	Manifests   []Manifest         `json:"manifests"`
	Revocations []RevocationRecord `json:"revocations"`
	Acceptances []Acceptance       `json:"acceptances"`
	Catalog     []CatalogEntry     `json:"catalog"`
	IndexLimit  int64              `json:"index_limit"` // leaves are [0,IndexLimit)
}

// Submission is the compressed issuance log handed to an auditor: aligned
// binary covering segments, each tagged with its purpose and queue
// generation. Compression merges complete adjacent entitled aligned
// segments of the SAME purpose and queue only.
type Submission struct {
	Entries []IssuanceEntry `json:"entries"`
}

// IssuanceEntry is one line of the compressed issuance log.
type IssuanceEntry struct {
	Span    Span   `json:"span"`
	Purpose string `json:"purpose"`
	Queue   uint64 `json:"queue"`
}

func (e IssuanceEntry) String() string {
	return fmt.Sprintf("%s/q%d:%s", e.Purpose, e.Queue, e.Span)
}

// RejectionKind enumerates why an acceptance was wrongly accepted.
type RejectionKind string

const (
	RejectUnknownCredential RejectionKind = "unknown-credential"
	RejectWrongEra          RejectionKind = "wrong-era"
	RejectRevoked           RejectionKind = "revoked-inherited-landmark"
	RejectPurposeMismatch   RejectionKind = "purpose-mismatch"
	RejectUnboundVersion    RejectionKind = "unbound-version"
	RejectVersionMismatch   RejectionKind = "bound-version-mismatch"
	RejectDoubleConsumption RejectionKind = "double-consumption"
	RejectBadSignature      RejectionKind = "bad-signature"
)

// Finding is a falsely accepted credential together with a verifiable leaf
// and ancestor witness. Every ref in Witness resolves through Lookup and is
// re-checked by VerifyWitness.
type Finding struct {
	Kind      RejectionKind `json:"kind"`
	Leaf      int64         `json:"leaf"`
	Purpose   string        `json:"purpose"`
	Queue     uint64        `json:"queue"`
	Version   uint64        `json:"version"`
	Era       int           `json:"era"`
	RevokedIn int           `json:"revoked_in_era,omitempty"`
	BoundRef  string        `json:"bound_ref,omitempty"`
	// Witness lists the presented leaf first, then, for version findings,
	// its renewal ancestors back to genesis; for revocation findings the
	// revoking era's landmark at the same leaf is appended.
	Witness []LandmarkRef `json:"witness"`
}

func (f Finding) String() string {
	return fmt.Sprintf("%s %s/q%d@%d:v%d era=%d revoked_in=%d bind=%q witness=%v",
		f.Kind, f.Purpose, f.Queue, f.Leaf, f.Version, f.Era, f.RevokedIn, f.BoundRef, f.Witness)
}

// Snapshot is the minimal consistent inventory of a scenario: per-purpose
// valid coverage, the unproven ranges, false-accept findings and stats.
type Snapshot struct {
	Coverage map[string][]Span `json:"coverage"`
	Unproven map[string][]Span `json:"unproven"`
	Findings []Finding         `json:"findings"`
	Stats    Stats             `json:"stats"`
}

// Stats summarizes the analysis.
type Stats struct {
	Leaves         int `json:"leaves"`
	Revoked        int `json:"revoked"`
	Findings       int `json:"findings"`
	UnprovenSegs   int `json:"unproven_segs"`
	DistinctLeaves int `json:"distinct_leaves"`
}

// Index is the resolved, integrity-checked view of a scenario.
type Index struct {
	Scenario  *Scenario
	byLineage map[string][]*Manifest
	byLeaf    map[int64][]*Manifest
	// revokeEra[leaf] is the earliest era at which leaf became revoked.
	revokeEra map[int64]int
}

// BuildIndex resolves a scenario and enforces the structural invariants of
// the synthesized data: contiguous version chains, manifests inside declared
// eras, and revocation records inside declared eras.
func BuildIndex(s *Scenario) (*Index, error) {
	if len(s.Eras) == 0 {
		return nil, fmt.Errorf("audit: scenario has no eras")
	}
	for i := range s.Eras {
		if s.Eras[i].Seq != uint64(i) {
			return nil, fmt.Errorf("audit: era %d has sequence %d", i, s.Eras[i].Seq)
		}
	}
	if s.IndexLimit <= 0 {
		return nil, fmt.Errorf("audit: index limit must be positive")
	}
	ix := &Index{
		Scenario:  s,
		byLineage: map[string][]*Manifest{},
		byLeaf:    map[int64][]*Manifest{},
		revokeEra: map[int64]int{},
	}
	for i := range s.Manifests {
		m := &s.Manifests[i]
		if m.Leaf < 0 || m.Leaf >= s.IndexLimit {
			return nil, fmt.Errorf("audit: leaf %d outside [0,%d)", m.Leaf, s.IndexLimit)
		}
		if m.Era < 0 || m.Era >= len(s.Eras) {
			return nil, fmt.Errorf("audit: manifest %s has unknown era %d", m.versionRef(), m.Era)
		}
		if m.Version == 0 {
			return nil, fmt.Errorf("audit: manifest %s has version 0", m.versionRef())
		}
		if m.Version == 1 && m.PrevVersion != 0 {
			return nil, fmt.Errorf("audit: genesis %s claims predecessor v%d", m.versionRef(), m.PrevVersion)
		}
		if m.Version > 1 && m.PrevVersion != m.Version-1 {
			return nil, fmt.Errorf("audit: %s must name immediate predecessor v%d", m.versionRef(), m.Version-1)
		}
		if m.Version > 1 && m.PrevEra > m.Era {
			return nil, fmt.Errorf("audit: %s predecessor era %d is in the future", m.versionRef(), m.PrevEra)
		}
		ix.byLineage[m.lineageKey()] = append(ix.byLineage[m.lineageKey()], m)
		ix.byLeaf[m.Leaf] = append(ix.byLeaf[m.Leaf], m)
	}
	for k, chain := range ix.byLineage {
		sort.Slice(chain, func(i, j int) bool { return chain[i].Version < chain[j].Version })
		if chain[0].Version != 1 {
			return nil, fmt.Errorf("audit: lineage %s starts at v%d, not genesis", k, chain[0].Version)
		}
		for i := 1; i < len(chain); i++ {
			if chain[i].Version != chain[i-1].Version+1 {
				return nil, fmt.Errorf("audit: lineage %s skips v%d", k, chain[i-1].Version+1)
			}
			if chain[i-1].Era > chain[i].Era {
				return nil, fmt.Errorf("audit: lineage %s goes back in time", k)
			}
			if chain[i].PrevEra != chain[i-1].Era {
				return nil, fmt.Errorf("audit: %s predecessor era %d, actual %d",
					chain[i].versionRef(), chain[i].PrevEra, chain[i-1].Era)
			}
		}
	}
	for _, r := range s.Revocations {
		if r.Leaf < 0 || r.Leaf >= s.IndexLimit {
			return nil, fmt.Errorf("audit: revocation leaf %d outside range", r.Leaf)
		}
		if r.Era < 0 || r.Era >= len(s.Eras) {
			return nil, fmt.Errorf("audit: revocation of %d has unknown era %d", r.Leaf, r.Era)
		}
		if cur, ok := ix.revokeEra[r.Leaf]; !ok || r.Era < cur {
			ix.revokeEra[r.Leaf] = r.Era
		}
	}
	return ix, nil
}

// Chain returns the versions of one lineage, ascending, or nil.
func (ix *Index) Chain(leaf int64, purpose string, queue uint64) []*Manifest {
	return ix.byLineage[lineageKey(leaf, purpose, queue)]
}

// Version returns the manifest for an exact version of a lineage, or nil.
func (ix *Index) Version(leaf int64, purpose string, queue uint64, version uint64) *Manifest {
	for _, m := range ix.Chain(leaf, purpose, queue) {
		if m.Version == version {
			return m
		}
	}
	return nil
}

// Current returns the highest version of a lineage, or nil.
func (ix *Index) Current(leaf int64, purpose string, queue uint64) *Manifest {
	chain := ix.Chain(leaf, purpose, queue)
	if len(chain) == 0 {
		return nil
	}
	return chain[len(chain)-1]
}

// Lookup resolves a landmark reference to a manifest, or nil.
func (ix *Index) Lookup(r LandmarkRef) *Manifest {
	for _, m := range ix.byLeaf[r.Leaf] {
		if m.Purpose == r.Purpose && m.Queue == r.Queue &&
			m.Era == r.Era && m.Version == r.Version {
			return m
		}
	}
	return nil
}

// RevokedAt reports whether the leaf is revoked as of the given era, and in
// which era that revocation took effect.
func (ix *Index) RevokedAt(leaf int64, era int) (revokedIn int, revoked bool) {
	r, ok := ix.revokeEra[leaf]
	if !ok || era < r {
		return 0, false
	}
	return r, true
}

// RevocationEra returns the era in which the leaf was revoked, if ever.
func (ix *Index) RevocationEra(leaf int64) (int, bool) {
	r, ok := ix.revokeEra[leaf]
	return r, ok
}

// ManifestsOf returns every layer stored at the given leaf number,
// regardless of purpose.
func (ix *Index) ManifestsOf(leaf int64) []*Manifest { return ix.byLeaf[leaf] }

// Purposes returns the sorted distinct purposes in the scenario.
func (ix *Index) Purposes() []string {
	seen := map[string]bool{}
	for _, m := range ix.Scenario.Manifests {
		seen[m.Purpose] = true
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Queues returns the sorted distinct queue generations in the scenario.
func (ix *Index) Queues() []uint64 {
	seen := map[uint64]bool{}
	for _, m := range ix.Scenario.Manifests {
		seen[m.Queue] = true
	}
	out := make([]uint64, 0, len(seen))
	for q := range seen {
		out = append(out, q)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
