package urn

import (
	"crypto/sha1"
	"encoding/hex"
	"strings"
)

// safeName is the filesystem-safe, collision-free log stem the live wrapper
// uses: unsanitized bytes become '_', the stem is capped, and a short sha1 of
// the uid is appended.
func safeName(uid string) string {
	var b strings.Builder
	for _, r := range uid {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
		if b.Len() >= 40 {
			break
		}
	}
	stem := b.String()
	if stem == "" {
		stem = "client"
	}
	sum := sha1.Sum([]byte(uid))
	return stem + "-" + hex.EncodeToString(sum[:])[:8]
}
