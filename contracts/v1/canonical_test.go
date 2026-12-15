package v1

import (
	"strings"
	"testing"
)

func TestCanonicalJSONSortsMapKeysAndOmitsHTMLChanges(t *testing.T) {
	input := map[string]any{"z": "<tag>", "a": 1}
	got, err := CanonicalJSON(input)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"a":1,"z":"<tag>"}`
	if string(got) != want {
		t.Fatalf("CanonicalJSON() = %s, want %s", got, want)
	}
}

func TestChainHashIsStableAndChangesWithPrevious(t *testing.T) {
	e := validProcessEvent()
	e.Attributes = map[string]string{"http": "<plain>"}
	a, err := ChainHash("", []Event{e})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ChainHash("", []Event{e})
	if err != nil {
		t.Fatal(err)
	}
	c, err := ChainHash(strings.Repeat("0", 64), []Event{e})
	if err != nil {
		t.Fatal(err)
	}
	if a != b || a == c || len(a) != 64 {
		t.Fatalf("unexpected hashes a=%s b=%s c=%s", a, b, c)
	}
}
