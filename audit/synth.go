package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"sort"
)

// Config controls synthetic scenario generation.
type Config struct {
	Name       string
	Seed       int64
	IndexLimit int64
	Eras       int
	Purposes   []string
	// QueuePlan lists queue generations and the era at which each opens.
	QueuePlan []QueueGen
	// LeavesPerEra is the average number of credential layers sealed per era.
	LeavesPerEra int
	// RevocationsPerEra is the average number of revocations recorded per era.
	RevocationsPerEra int
	// RenewalsPerEra is the average number of offline renewals sealed per era.
	RenewalsPerEra int
	// AcceptancesPerEra is the average number of observed acceptances.
	AcceptancesPerEra int
	// BaseTime is the synthesized start timestamp (epoch seconds).
	BaseTime int64
}

// QueueGen describes a queue generation opening: when it starts and how many
// eras it spans.
type QueueGen struct {
	Gen      uint64
	StartEra int
	EndEra   int
}

// Generate builds a complete synthetic scenario from a config. All catalog
// paths, times and signature statuses are synthesized here; nothing is read
// from disk, and the rand source is seeded so runs are reproducible.
func Generate(cfg Config) (*Scenario, error) {
	if cfg.IndexLimit <= 0 {
		return nil, fmt.Errorf("audit: index limit must be positive")
	}
	if cfg.Eras <= 0 {
		return nil, fmt.Errorf("audit: need at least one era")
	}
	if len(cfg.Purposes) == 0 {
		cfg.Purposes = []string{"login", "refresh"}
	}
	rng := rand.New(rand.NewSource(cfg.Seed))
	base := cfg.BaseTime
	if base == 0 {
		base = 1_700_000_000
	}
	s := &Scenario{Name: cfg.Name, IndexLimit: cfg.IndexLimit}
	s.Eras = make([]Era, cfg.Eras)
	prev := ""
	for i := 0; i < cfg.Eras; i++ {
		prev = eraLink(prev, i)
		s.Eras[i] = Era{Seq: uint64(i), Prev: prev, SealedAt: base + int64(i)*3600}
	}
	// Catalog is synthesized per era: one credential artifact per manifest.
	s.Catalog = make([]CatalogEntry, 0, cfg.Eras*8)

	type lineage struct {
		leaf    int64
		purpose string
		queue   uint64
		version uint64
		prevEra int
	}
	chainEnd := map[string]*lineage{}
	appended := 0
	queueAt := func(era int) []uint64 {
		var out []uint64
		for _, q := range cfg.QueuePlan {
			if era >= q.StartEra && (q.EndEra == 0 || era < q.EndEra) {
				out = append(out, q.Gen)
			}
		}
		if len(out) == 0 {
			out = append(out, 1)
		}
		return out
	}
	for era := 0; era < cfg.Eras; era++ {
		qs := queueAt(era)
		perEraLeaves := cfg.LeavesPerEra
		if perEraLeaves <= 0 {
			perEraLeaves = 1
		}
		usedLeaves := map[int64]bool{}
		usedLayers := map[string]bool{}
		for k := 0; k < perEraLeaves; k++ {
			leaf := int64(rng.Intn(int(cfg.IndexLimit)))
			purpose := cfg.Purposes[rng.Intn(len(cfg.Purposes))]
			queue := qs[rng.Intn(len(qs))]
			key := lineageKey(leaf, purpose, queue)
			if usedLayers[key] || usedLeaves[leaf] {
				continue
			}
			usedLayers[key] = true
			usedLeaves[leaf] = true
			m := Manifest{
				Leaf: leaf, Purpose: purpose, Queue: queue, Era: era,
				Version: 1, Sig: SigVerified, At: base + int64(era)*3600,
			}
			if prevLine := chainEnd[key]; prevLine != nil {
				m.Version = prevLine.version + 1
				m.PrevVersion = prevLine.version
				m.PrevEra = prevLine.prevEra
			}
			m.Artifact = artifactPath(m)
			s.Manifests = append(s.Manifests, m)
			chainEnd[key] = &lineage{leaf: leaf, purpose: purpose, queue: queue, version: m.Version, prevEra: era}
			s.Catalog = append(s.Catalog, CatalogEntry{
				Path: m.Artifact, Size: 512 + int64(rng.Intn(2048)), Mode: "0644",
				At: m.At, Sig: SigVerified,
			})
			appended++
		}
		// Offline renewals: add a new version on top of an existing lineage.
		for k := 0; k < cfg.RenewalsPerEra; k++ {
			keys := make([]string, 0, len(chainEnd))
			for kk := range chainEnd {
				keys = append(keys, kk)
			}
			sort.Strings(keys)
			if len(keys) == 0 {
				break
			}
			ln := chainEnd[keys[rng.Intn(len(keys))]]
			// A renewal must be sealed in a later era than its predecessor.
			if ln.prevEra >= era {
				continue
			}
			m := Manifest{
				Leaf: ln.leaf, Purpose: ln.purpose, Queue: ln.queue, Era: era,
				Version: ln.version + 1, PrevVersion: ln.version, PrevEra: ln.prevEra,
				Sig: SigVerified, At: base + int64(era)*3600,
			}
			m.Artifact = artifactPath(m)
			s.Manifests = append(s.Manifests, m)
			ln.version = m.Version
			ln.prevEra = era
			s.Catalog = append(s.Catalog, CatalogEntry{
				Path: m.Artifact, Size: 512 + int64(rng.Intn(2048)), Mode: "0644",
				At: m.At, Sig: SigVerified,
			})
		}
		// Revocations are recorded against ORIGINAL leaf numbers.
		for k := 0; k < cfg.RevocationsPerEra; k++ {
			leaf := int64(rng.Intn(int(cfg.IndexLimit)))
			s.Revocations = append(s.Revocations, RevocationRecord{
				Leaf: leaf, Era: era, At: base + int64(era)*3600 + 7, By: "site-a",
			})
		}
	}
	// A few deliberately bad signatures so the audit has something to reject.
	for i := 0; i < len(s.Manifests); i++ {
		if rng.Intn(50) == 0 {
			s.Manifests[i].Sig = SigBad
		}
	}
	// Synthesize acceptances: mostly valid, with a deliberate, seeded set of
	// each violation kind so every rule in Evaluate has a live example.
	for era := range s.Eras {
		for k := 0; k < cfg.AcceptancesPerEra; k++ {
			if len(s.Manifests) == 0 {
				break
			}
			m := s.Manifests[rng.Intn(len(s.Manifests))]
			// Present at the layer's own era (or later) so the base case is
			// valid; violations below override fields explicitly.
			presentEra := m.Era
			if era > m.Era {
				presentEra = era
			}
			id := fmt.Sprintf("acc-%d-%d", era, k)
			roll := rng.Intn(16)
			switch {
			case roll == 0:
				// Wrong era: present before the layer was sealed.
				if m.Era == 0 {
					continue
				}
				s.Acceptances = append(s.Acceptances, Acceptance{
					ID: id, Leaf: m.Leaf, Purpose: m.Purpose, Queue: m.Queue,
					Version: m.Version, Era: 0, At: base + 11,
				})
			case roll == 1 && m.Version > 1:
				// Unbound second confirmation after an offline session.
				s.Acceptances = append(s.Acceptances, Acceptance{
					ID: id, Leaf: m.Leaf, Purpose: m.Purpose, Queue: m.Queue,
					Version: m.Version, Era: presentEra, At: base + int64(presentEra)*3600 + 11,
					SecondConfirm: true,
				})
			case roll == 2 && m.Version > 1:
				// Second confirmation binding the presented version itself,
				// which cannot have been consumed earlier.
				ref := VersionRef{Leaf: m.Leaf, Purpose: m.Purpose, Queue: m.Queue, Version: m.Version}
				s.Acceptances = append(s.Acceptances, Acceptance{
					ID: id, Leaf: m.Leaf, Purpose: m.Purpose, Queue: m.Queue,
					Version: m.Version, Era: presentEra, At: base + int64(presentEra)*3600 + 11,
					Binds: &ref, SecondConfirm: true, Offline: true,
				})
			case roll == 3:
				// Same leaf, different purpose: must be rejected, never merged.
				other := "refresh"
				if m.Purpose == "refresh" {
					other = "login"
				}
				s.Acceptances = append(s.Acceptances, Acceptance{
					ID: id, Leaf: m.Leaf, Purpose: other, Queue: m.Queue,
					Version: 1, Era: presentEra, At: base + int64(presentEra)*3600 + 11,
				})
			case roll == 4:
				// Accept a leaf after it was revoked.
				if revEra, ok := revokeEraOf(s.Revocations, m.Leaf); ok && revEra <= presentEra {
					s.Acceptances = append(s.Acceptances, Acceptance{
						ID: id, Leaf: m.Leaf, Purpose: m.Purpose, Queue: m.Queue,
						Version: m.Version, Era: presentEra, At: base + int64(presentEra)*3600 + 11,
					})
				}
			default:
				// Valid acceptance; occasionally a valid offline+confirmation
				// pair binding the actual predecessor. The predecessor must
				// have been consumed offline at an earlier era.
				a := Acceptance{
					ID: id, Leaf: m.Leaf, Purpose: m.Purpose, Queue: m.Queue,
					Version: m.Version, Era: presentEra, At: base + int64(presentEra)*3600 + 11,
				}
				if m.Version > 1 && rng.Intn(2) == 0 && m.PrevEra < presentEra {
					prev := predecessorOf(s.Manifests, m)
					if prev == nil {
						break
					}
					offlineEra := prev.Era
					s.Acceptances = append(s.Acceptances, Acceptance{
						ID: id + "-offline", Leaf: prev.Leaf, Purpose: prev.Purpose, Queue: prev.Queue,
						Version: prev.Version, Era: offlineEra, At: base + int64(offlineEra)*3600 + 9,
						Offline: true,
					})
					ref := VersionRef{Leaf: m.Leaf, Purpose: m.Purpose, Queue: m.Queue, Version: m.Version - 1}
					a.Binds = &ref
					a.SecondConfirm = true
				}
				s.Acceptances = append(s.Acceptances, a)
			}
		}
	}
	return s, nil
}

// revokeEraOf returns the earliest era at which a leaf was revoked.
func revokeEraOf(records []RevocationRecord, leaf int64) (int, bool) {
	best, ok := 0, false
	for _, r := range records {
		if r.Leaf != leaf {
			continue
		}
		if !ok || r.Era < best {
			best, ok = r.Era, true
		}
	}
	return best, ok
}

// predecessorOf finds the manifest that is the immediate renewal predecessor
// of m: same lineage, one version lower.
func predecessorOf(manifests []Manifest, m Manifest) *Manifest {
	for i := range manifests {
		p := &manifests[i]
		if p.Leaf == m.Leaf && p.Purpose == m.Purpose && p.Queue == m.Queue &&
			p.Version == m.Version-1 {
			return p
		}
	}
	return nil
}

func eraLink(prev string, era int) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s/%d", prev, era)))
	return hex.EncodeToString(h[:])
}

// artifactPath synthesizes a directory path for one credential layer. The
// path encodes purpose, queue, leaf and version so witnesses are locatable.
func artifactPath(m Manifest) string {
	return fmt.Sprintf("catalog/%s/q%d/%06d/v%d.cred", m.Purpose, m.Queue, m.Leaf, m.Version)
}
