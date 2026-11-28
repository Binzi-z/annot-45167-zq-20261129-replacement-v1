package fixture

import (
	"encoding/json"
	"os"
	"testing"
)

func TestPublicInput(t *testing.T) {
	raw, err := os.ReadFile("fixture.json")
	if err != nil {
		t.Fatal(err)
	}
	var sample map[string]json.RawMessage
	if err := json.Unmarshal(raw, &sample); err != nil {
		t.Fatal(err)
	}
	if prompt, err := os.ReadFile("task/PROMPT.txt"); err != nil || len(prompt) == 0 {
		t.Fatal("missing prompt")
	}
	for key, size := range map[string]int{"spans": 3, "purposes": 3, "eras": 3} {
		var entries []json.RawMessage
		if err := json.Unmarshal(sample[key], &entries); err != nil || len(entries) != size {
			t.Fatal(key, size, err)
		}
	}
}
