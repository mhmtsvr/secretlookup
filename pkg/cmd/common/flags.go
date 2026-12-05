package common

import (
	"errors"
	"strings"
)

const maskedValue = "********"

type SearchFlags struct {
	Key        string `short:"k" help:"Search term for key names: matches keys that contain it, or that it contains"`
	Value      string `short:"v" help:"Search term for secret values: matches values that contain it"`
	Reveal     bool   `short:"r" help:"Print secret values in plaintext instead of masking them"`
	IgnoreCase bool   `short:"i" help:"Match search terms case-insensitively"`
}

// Validate is called by kong after parsing. At least one search term is required.
func (f *SearchFlags) Validate() error {
	if f.Key == "" && f.Value == "" {
		return errors.New("provide --key (-k), --value (-v), or both")
	}
	return nil
}

// MatchKey reports whether key satisfies the key search term. The key matches
// when it contains the term, or the term contains the key (e.g. "aaDB_PASS"
// finds "DB_PASS"). Without a key term every key matches.
func (f *SearchFlags) MatchKey(key string) bool {
	if f.Key == "" {
		return true
	}
	key, term := f.fold(key), f.fold(f.Key)
	return strings.Contains(key, term) || strings.Contains(term, key)
}

// MatchValue reports whether value satisfies the value search term. Without a
// value term every value matches.
func (f *SearchFlags) MatchValue(value string) bool {
	if f.Value == "" {
		return true
	}
	return strings.Contains(f.fold(value), f.fold(f.Value))
}

// DisplayValue returns value as it should be printed: masked unless Reveal is set.
func (f *SearchFlags) DisplayValue(value string) string {
	if f.Reveal {
		return value
	}
	return maskedValue
}

func (f *SearchFlags) fold(s string) string {
	if f.IgnoreCase {
		return strings.ToLower(s)
	}
	return s
}
