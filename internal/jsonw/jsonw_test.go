package jsonw

import "testing"

func TestMarshalIndentNoEscape(t *testing.T) {
	got, err := Marshal(map[string]any{"a": "x<y>"})
	if err != nil {
		t.Fatal(err)
	}
	want := "{\n  \"a\": \"x<y>\"\n}"
	if string(got) != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
