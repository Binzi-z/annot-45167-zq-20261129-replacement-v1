package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

// Fixture is the compact public input: a list of binary covering segments,
// each tagged with a purpose and a queue generation (the task calls the
// generation an "era"). A segment's purpose+generation decides its layer, so
// two entries with the same leaf numbers but different purposes or
// generations are never merged.
type Fixture struct {
	Spans    [][2]int64 `json:"spans"`
	Purposes []string   `json:"purposes"`
	Eras     []uint64   `json:"eras"` // queue generations, one per span
}

// LoadFixture reads and validates a fixture file.
func LoadFixture(path string) (*Fixture, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f Fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("audit: fixture %s: %w", path, err)
	}
	if len(f.Spans) != len(f.Purposes) || len(f.Spans) != len(f.Eras) {
		return nil, fmt.Errorf("audit: fixture has %d spans, %d purposes, %d eras",
			len(f.Spans), len(f.Purposes), len(f.Eras))
	}
	return &f, nil
}

// Submission converts the fixture to a compressed issuance log, using the
// era as the queue generation.
func (f *Fixture) Submission() Submission {
	sub := Submission{Entries: make([]IssuanceEntry, 0, len(f.Spans))}
	for i, s := range f.Spans {
		sub.Entries = append(sub.Entries, IssuanceEntry{
			Span:    Span{Lo: s[0], Hi: s[1]},
			Purpose: f.Purposes[i],
			Queue:   f.Eras[i],
		})
	}
	return sub
}

// Limit returns the exclusive upper bound of the fixture's leaves.
func (f *Fixture) Limit() int64 {
	var hi int64
	for _, s := range f.Spans {
		if s[1] > hi {
			hi = s[1]
		}
	}
	return hi
}

// FixtureReport summarizes the fixture geometry: what validates, which
// segments overlap inside one layer, which leaves carry more than one
// purpose (entanglement), which leaves carry more than one layer of the same
// purpose across queue generations (which must stay separate), and the
// per-layer coverage/unproven split.
type FixtureReport struct {
	Limit     int64         `json:"limit"`
	Valid     bool          `json:"valid"`
	Error     string        `json:"error,omitempty"`
	Layers    []LayerReport `json:"layers"`
	Entangled []int64       `json:"entangled_leaves"`
	// Stacked lists leaves carrying more than one (purpose,queue) layer.
	Stacked []int64 `json:"stacked_leaves"`
	// Barriers lists adjacent complete segments that were kept apart because
	// their purpose or queue generation differs. Each is "a | b".
	Barriers []string `json:"barriers"`
}

// LayerReport is the coverage of one (purpose, queue) layer.
type LayerReport struct {
	Purpose  string `json:"purpose"`
	Queue    uint64 `json:"queue"`
	Entries  int    `json:"entries"`
	Coverage []Span `json:"coverage"`
	Unproven []Span `json:"unproven"`
	// Overlaps lists pairs of entries of this layer that share leaves.
	Overlaps []string `json:"overlaps,omitempty"`
}

// AnalyzeFixture validates a fixture and produces its per-layer report.
func AnalyzeFixture(f *Fixture) FixtureReport {
	sub := f.Submission()
	limit := f.Limit()
	rep := FixtureReport{Limit: limit}
	if err := ValidateSubmission(sub, limit); err != nil {
		rep.Error = err.Error()
		rep.Valid = false
	} else {
		rep.Valid = true
	}

	type key struct {
		purpose string
		queue   uint64
	}
	var order []key
	seen := map[key]bool{}
	for _, e := range sub.Entries {
		k := key{e.Purpose, e.Queue}
		if !seen[k] {
			seen[k] = true
			order = append(order, k)
		}
	}
	for _, k := range order {
		var spans []Span
		count := 0
		for _, e := range sub.Entries {
			if e.Purpose == k.purpose && e.Queue == k.queue {
				spans = append(spans, e.Span)
				count++
			}
		}
		cov := Canonicalize(spans)
		rep.Layers = append(rep.Layers, LayerReport{
			Purpose:  k.purpose,
			Queue:    k.queue,
			Entries:  count,
			Coverage: cov,
			Unproven: Complement(0, limit, cov),
			Overlaps: RefOverlaps(Submission{Entries: filterLayer(sub, k.purpose, k.queue)}),
		})
	}
	// Purpose entanglement: a leaf covered by two different purposes.
	byPurpose := map[int64]map[string]bool{}
	byLayer := map[int64]map[string]bool{}
	for _, e := range sub.Entries {
		for l := e.Span.Lo; l < e.Span.Hi && l < limit; l++ {
			if byPurpose[l] == nil {
				byPurpose[l] = map[string]bool{}
			}
			byPurpose[l][e.Purpose] = true
			if byLayer[l] == nil {
				byLayer[l] = map[string]bool{}
			}
			byLayer[l][fmt.Sprintf("%s|%d", e.Purpose, e.Queue)] = true
		}
	}
	for l, ps := range byPurpose {
		if len(ps) > 1 {
			rep.Entangled = append(rep.Entangled, l)
		}
	}
	for l, ls := range byLayer {
		if len(ls) > 1 {
			rep.Stacked = append(rep.Stacked, l)
		}
	}
	sort.Slice(rep.Entangled, func(i, j int) bool { return rep.Entangled[i] < rep.Entangled[j] })
	sort.Slice(rep.Stacked, func(i, j int) bool { return rep.Stacked[i] < rep.Stacked[j] })
	rep.Barriers = LayerBarriers(sub)
	return rep
}

// LayerBarriers reports adjacent complete aligned segments that touch at a
// boundary but were not merged because their layer differs. These are the
// "same numbers, different purpose/generation" boundaries the task forbids
// merging across.
func LayerBarriers(sub Submission) []string {
	type seg struct {
		span    Span
		purpose string
		queue   uint64
	}
	segs := make([]seg, 0, len(sub.Entries))
	for _, e := range sub.Entries {
		segs = append(segs, seg{e.Span, e.Purpose, e.Queue})
	}
	sort.Slice(segs, func(i, j int) bool {
		if segs[i].span.Lo != segs[j].span.Lo {
			return segs[i].span.Lo < segs[j].span.Lo
		}
		return segs[i].span.Hi < segs[j].span.Hi
	})
	var out []string
	for i := 0; i < len(segs); i++ {
		for j := i + 1; j < len(segs); j++ {
			a, b := segs[i], segs[j]
			if a.span.Hi != b.span.Lo || a.purpose == b.purpose && a.queue == b.queue {
				continue
			}
			out = append(out, fmt.Sprintf("%s/q%d:%s | %s/q%d:%s",
				a.purpose, a.queue, a.span, b.purpose, b.queue, b.span))
		}
	}
	sort.Strings(out)
	return out
}

func filterLayer(sub Submission, purpose string, queue uint64) []IssuanceEntry {
	var out []IssuanceEntry
	for _, e := range sub.Entries {
		if e.Purpose == purpose && e.Queue == queue {
			out = append(out, e)
		}
	}
	return out
}
