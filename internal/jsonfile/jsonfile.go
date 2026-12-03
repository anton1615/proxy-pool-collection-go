// Package jsonfile writes JSON state files atomically, matching the Python
// surfaces' indent and key-order quirks.
package jsonfile

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
)

// Options selects the on-disk shape. Zero Indent means compact JSON.
type Options struct {
	Indent   int
	SortKeys bool
	Mode     os.FileMode
}

// WriteAtomic writes v to path via a same-directory temp file and rename.
func WriteAtomic(path string, v any, opts Options) error {
	if opts.Mode == 0 {
		opts.Mode = 0o600
	}
	data, err := Encode(v, opts)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(opts.Mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Encode renders JSON with the Python-equivalent separators: indent=1 uses
// one space per level, indent=2 two spaces, and SortKeys sorts object keys.
func Encode(v any, opts Options) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if opts.SortKeys {
		var generic any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&generic); err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if err := writeValue(&buf, generic, opts.Indent, 0); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if opts.Indent > 0 {
		enc.SetIndent("", repeat(' ', opts.Indent))
	}
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	// Python's json.dump keeps no trailing newline; state files match that.
	return out, nil
}

func writeValue(buf *bytes.Buffer, v any, indent, level int) error {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			newline(buf, indent, level+1)
			key, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(key)
			buf.WriteString(": ")
			if err := writeValue(buf, x[k], indent, level+1); err != nil {
				return err
			}
		}
		if len(keys) > 0 {
			newline(buf, indent, level)
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			newline(buf, indent, level+1)
			if err := writeValue(buf, item, indent, level+1); err != nil {
				return err
			}
		}
		if len(x) > 0 {
			newline(buf, indent, level)
		}
		buf.WriteByte(']')
	default:
		var sc bytes.Buffer
		enc := json.NewEncoder(&sc)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(x); err != nil {
			return err
		}
		buf.Write(bytes.TrimSuffix(sc.Bytes(), []byte("\n")))
	}
	return nil
}

func newline(buf *bytes.Buffer, indent, level int) {
	if indent <= 0 {
		return
	}
	buf.WriteByte('\n')
	buf.WriteString(repeat(' ', indent*level))
}

func repeat(c byte, n int) string {
	if n <= 0 {
		return ""
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = c
	}
	return string(b)
}
