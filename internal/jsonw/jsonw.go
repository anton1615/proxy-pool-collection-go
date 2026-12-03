// Package jsonw renders API responses the way the Python servers do:
// indent=2, no HTML escaping, no trailing newline.
package jsonw

import (
	"bytes"
	"encoding/json"
)

// Marshal renders v as an indent=2 JSON body.
func Marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
