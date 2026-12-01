package fixture

import (
	"fmt"
	"sort"
	"time"
)

// Era is a synthetic logical clock tick. All timestamps in the audit are
// derived from a fixed base time; nothing reads the wall clock or the network.
type Era uint64

func (e Era) String() string { return fmt.Sprintf("era-%d", e) }

// EraInfo is the synthesized directory time for one era.
type EraInfo struct {
	Era   Era
	Start time.Time
	End   time.Time
	Label string
}

// SyntheticBase is the fixed anchor for all synthesized times.
var SyntheticBase = time.Date(2026, time.December, 2, 8, 0, 0, 0, time.UTC)

// Clock maps eras to synthesized half-open time intervals.
type Clock struct {
	Base  time.Time
	Step  time.Duration
	Infos []EraInfo
}

// NewClock synthesizes eras [0, maxEra] from a fixed base.
func NewClock(base time.Time, step time.Duration, maxEra Era) Clock {
	c := Clock{Base: base, Step: step}
	for e := Era(0); e <= maxEra; e++ {
		start := base.Add(time.Duration(e) * step)
		c.Infos = append(c.Infos, EraInfo{
			Era:   e,
			Start: start,
			End:   start.Add(step),
			Label: fmt.Sprintf("synthetic-era-%d", e),
		})
	}
	return c
}

// At returns the synthesized time window for an era.
func (c Clock) At(e Era) (EraInfo, bool) {
	if int(e) >= len(c.Infos) || c.Infos[e].Era != e {
		return EraInfo{}, false
	}
	return c.Infos[e], true
}

// TimeString is the deterministic RFC3339 representation used in reports.
func (c Clock) TimeString(e Era) string {
	if info, ok := c.At(e); ok {
		return info.Start.Format(time.RFC3339)
	}
	return "unknown-era"
}

// SignatureStatus is the synthesized outcome of verifying a site's signed
// issuance root. Only SignatureVerified credentials count as valid.
type SignatureStatus string

const (
	SignatureMissing  SignatureStatus = "missing"
	SignatureUnknown  SignatureStatus = "unknown"
	SignatureVerified SignatureStatus = "verified"
	SignatureFailed   SignatureStatus = "failed"
)

// Verified reports whether the status is a successful signature verification.
func (s SignatureStatus) Verified() bool { return s == SignatureVerified }

// SiteInfo is one synthetic directory entry. A site may retain only compressed
// range credentials (CompressedOnly), and its signature outcome is recorded per
// era.
type SiteInfo struct {
	ID             string
	Name           string
	Retained       []Purpose
	CompressedOnly bool
	Signatures     map[Era]SignatureStatus
}

// Directory is the synthesized site directory.
type Directory struct {
	Sites []SiteInfo
}

// Site looks up one directory entry.
func (d Directory) Site(id string) (SiteInfo, bool) {
	for _, s := range d.Sites {
		if s.ID == id {
			return s, true
		}
	}
	return SiteInfo{}, false
}

// Status returns the synthesized signature status for a site and era.
func (d Directory) Status(site string, era Era) SignatureStatus {
	s, ok := d.Site(site)
	if !ok {
		return SignatureMissing
	}
	st, ok := s.Signatures[era]
	if !ok {
		return SignatureUnknown
	}
	return st
}

// SortedSites returns a deterministic copy of the directory.
func (d Directory) SortedSites() []SiteInfo {
	out := append([]SiteInfo(nil), d.Sites...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	for i := range out {
		out[i].Retained = append([]Purpose(nil), out[i].Retained...)
		sort.Slice(out[i].Retained, func(a, b int) bool { return out[i].Retained[a] < out[i].Retained[b] })
	}
	return out
}

// EraList returns the sorted eras that have any recorded signature status.
func (d Directory) EraList() []Era {
	seen := make(map[Era]bool)
	var out []Era
	for _, s := range d.Sites {
		for e := range s.Signatures {
			if !seen[e] {
				seen[e] = true
				out = append(out, e)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// Validate checks directory invariants.
func (d Directory) Validate() error {
	seen := make(map[string]bool)
	for _, s := range d.Sites {
		if s.ID == "" {
			return fmt.Errorf("directory: empty site id")
		}
		if seen[s.ID] {
			return fmt.Errorf("directory: duplicate site %q", s.ID)
		}
		seen[s.ID] = true
		for p := range s.Retained {
			if !s.Retained[p].Known() {
				return fmt.Errorf("directory: site %q has unknown purpose %q", s.ID, s.Retained[p])
			}
		}
	}
	return nil
}

// World is the complete synthesized audit input: directory, time, issuance,
// revocations, the offline batch and the confirmation that must bind it.
type World struct {
	Name        string
	Limit       uint64
	AuditEra    Era
	TTL         Era // short-lived session credential lifetime, in eras
	SnapshotEra Era // era at which the offline terminal consumed the batch
	Terminal    string
	Clock       Clock
	Directory   Directory
	Issuance    IssuanceLog
	Revocations []Revocation
	Batch       []SessionCredential
	Confirm     Confirmation
}

// Validate checks world invariants before an audit.
func (w *World) Validate() error {
	if w.Name == "" {
		return fmt.Errorf("world: empty name")
	}
	if w.Limit == 0 {
		return fmt.Errorf("world: zero limit")
	}
	if w.Limit > maxUniverse {
		return fmt.Errorf("world: limit %d exceeds supported universe %d", w.Limit, uint64(maxUniverse))
	}
	if w.SnapshotEra > w.AuditEra {
		return fmt.Errorf("world: snapshot era %d after audit era %d", w.SnapshotEra, w.AuditEra)
	}
	if err := w.Directory.Validate(); err != nil {
		return err
	}
	if err := w.Issuance.Validate(); err != nil {
		return err
	}
	if err := w.Issuance.checkTierConsistency(); err != nil {
		return err
	}
	for i, r := range w.Revocations {
		if err := r.Validate(w.Limit); err != nil {
			return fmt.Errorf("revocation %d: %w", i, err)
		}
	}
	return nil
}

// maxUniverse bounds the ordinal space to what the sparse tree can represent
// with a single root interval.
const maxUniverse = uint64(1) << 62
