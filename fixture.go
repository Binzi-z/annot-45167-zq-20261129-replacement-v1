package fixture

import (
	"encoding/json"
	"fmt"
	"os"
)

// PurposeList accepts either one purpose string or an array of them, so a span
// may carry several purposes that all share its range.
type PurposeList []string

// UnmarshalJSON decodes "login" or ["login","refresh"].
func (p *PurposeList) UnmarshalJSON(data []byte) error {
	var one string
	if err := json.Unmarshal(data, &one); err == nil {
		*p = PurposeList{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return fmt.Errorf("purpose must be a string or array of strings: %w", err)
	}
	*p = PurposeList(many)
	return nil
}

// Fixture is the on-disk public fixture. It carries range geometry only; the
// directory, times and signature statuses are synthesized by the audit.
type Fixture struct {
	Spans    [][2]uint64   `json:"spans"`
	Purposes []PurposeList `json:"purposes"`
	Eras     []uint64      `json:"eras"`
	Queues   []uint64      `json:"queues,omitempty"`
}

// LoadFixture reads and validates a fixture file.
func LoadFixture(path string) (*Fixture, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f Fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("fixture: %w", err)
	}
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return &f, nil
}

// Validate checks fixture dimensions and values.
func (f *Fixture) Validate() error {
	n := len(f.Spans)
	if n == 0 {
		return fmt.Errorf("fixture: no spans")
	}
	if len(f.Purposes) != n || len(f.Eras) != n {
		return fmt.Errorf("fixture: spans/purposes/eras length mismatch (%d/%d/%d)", n, len(f.Purposes), len(f.Eras))
	}
	if len(f.Queues) != 0 && len(f.Queues) != n {
		return fmt.Errorf("fixture: queues length %d != spans %d", len(f.Queues), n)
	}
	for i, sp := range f.Spans {
		if sp[1] <= sp[0] {
			return fmt.Errorf("fixture: span %d is empty or inverted: [%d,%d)", i, sp[0], sp[1])
		}
		if len(f.Purposes[i]) == 0 {
			return fmt.Errorf("fixture: span %d has no purposes", i)
		}
		for _, p := range f.Purposes[i] {
			if !Purpose(p).Known() {
				return fmt.Errorf("fixture: span %d has unknown purpose %q", i, p)
			}
		}
	}
	return nil
}

// QueueAt returns the queue generation for span i, defaulting to 1.
func (f *Fixture) QueueAt(i int) uint64 {
	if i < len(f.Queues) {
		return f.Queues[i]
	}
	return 1
}
