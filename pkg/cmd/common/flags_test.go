package common

import (
	"testing"

	"gotest.tools/v3/assert"
)

func TestMatchKey(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		flags SearchFlags
		key   string
		want  bool
	}{
		"key contains term": {
			flags: SearchFlags{Key: "PASS"},
			key:   "DB_PASS",
			want:  true,
		},
		"term contains key": {
			flags: SearchFlags{Key: "aaDB_PASS"},
			key:   "DB_PASS",
			want:  true,
		},
		"unrelated key": {
			flags: SearchFlags{Key: "REDIS"},
			key:   "DB_PASS",
			want:  false,
		},
		"case differs": {
			flags: SearchFlags{Key: "db_pass"},
			key:   "DB_PASS",
			want:  false,
		},
		"case differs with ignore case": {
			flags: SearchFlags{Key: "db_pass", IgnoreCase: true},
			key:   "DB_PASS",
			want:  true,
		},
		"no key term matches everything": {
			flags: SearchFlags{Value: "x"},
			key:   "DB_PASS",
			want:  true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, tt.flags.MatchKey(tt.key) == tt.want)
		})
	}
}

func TestMatchValue(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		flags SearchFlags
		value string
		want  bool
	}{
		"value contains term": {
			flags: SearchFlags{Value: "redis"},
			value: "redis://test-redis.example.com",
			want:  true,
		},
		"term longer than value": {
			flags: SearchFlags{Value: "redis://test-redis.example.com"},
			value: "redis",
			want:  false,
		},
		"case differs": {
			flags: SearchFlags{Value: "REDIS"},
			value: "redis://test-redis.example.com",
			want:  false,
		},
		"case differs with ignore case": {
			flags: SearchFlags{Value: "REDIS", IgnoreCase: true},
			value: "redis://test-redis.example.com",
			want:  true,
		},
		"no value term matches everything": {
			flags: SearchFlags{Key: "x"},
			value: "anything",
			want:  true,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, tt.flags.MatchValue(tt.value) == tt.want)
		})
	}
}

func TestDisplayValue(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		flags SearchFlags
		want  string
	}{
		"masked by default": {
			flags: SearchFlags{},
			want:  "********",
		},
		"revealed": {
			flags: SearchFlags{Reveal: true},
			want:  "test-secret",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assert.Check(t, tt.flags.DisplayValue("test-secret") == tt.want)
		})
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		flags   SearchFlags
		wantErr bool
	}{
		"no terms": {
			flags:   SearchFlags{},
			wantErr: true,
		},
		"key only": {
			flags:   SearchFlags{Key: "DB"},
			wantErr: false,
		},
		"value only": {
			flags:   SearchFlags{Value: "x"},
			wantErr: false,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			err := tt.flags.Validate()
			assert.Check(t, (err != nil) == tt.wantErr)
		})
	}
}
