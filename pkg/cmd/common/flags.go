package common

import "errors"

type SearchFlags struct {
	Key    string `short:"k" help:"Search term for key names: matches keys that contain it, or that it contains"`
	Value  string `short:"v" help:"Search term for secret values: matches values that contain it"`
	Reveal bool   `short:"r" help:"Print secret values in plaintext instead of masking them"`
}

// Validate is called by kong after parsing. At least one search term is required.
func (f *SearchFlags) Validate() error {
	if f.Key == "" && f.Value == "" {
		return errors.New("provide --key (-k), --value (-v), or both")
	}
	return nil
}
