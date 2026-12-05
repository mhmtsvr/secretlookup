package vault

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"gotest.tools/v3/assert"
	"gotest.tools/v3/assert/cmp"

	"github.com/mhmtsvr/secretlookup/pkg/cmd/common"
)

var errForbidden = errors.New("permission denied")

// fakeStore serves a tree of secrets. Directory names carry a trailing slash.
type fakeStore struct {
	dirs    map[string][]string
	secrets map[string]map[string]any
	failing map[string]error
}

func (f *fakeStore) List(_ context.Context, path string) ([]string, error) {
	err := f.failing[path]
	if err != nil {
		return nil, err
	}
	return f.dirs[path], nil
}

func (f *fakeStore) Read(_ context.Context, path string) (map[string]any, error) {
	err := f.failing[path]
	if err != nil {
		return nil, err
	}
	return f.secrets[path], nil
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		dirs: map[string][]string{
			"secret/":              {"infra/", "app"},
			"secret/infra/":        {"redis", "postgres", "nested/"},
			"secret/infra/nested/": {"deep"},
		},
		secrets: map[string]map[string]any{
			"secret/app": {
				"DB_PASS": "test-app-pass",
			},
			"secret/infra/redis": {
				"REDIS_URL":  "redis://test-redis.example.com",
				"REDIS_PASS": "test-redis-pass",
			},
			"secret/infra/postgres": {
				"DB_PASS": "test-pg-pass",
				"DB_PORT": float64(5432),
				"OPTIONS": map[string]any{"sslmode": "require"},
			},
			"secret/infra/nested/deep": {
				"DEEP_PASS": "test-deep-pass",
			},
		},
		failing: map[string]error{},
	}
}

func TestSearch(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		cmd  Cmd
		want []match
	}{
		"key search walks nested directories": {
			cmd: Cmd{
				SearchFlags: common.SearchFlags{Key: "PASS"},
				Path:        "secret/",
			},
			want: []match{
				{Path: "secret/app", Key: "DB_PASS", Value: "********"},
				{Path: "secret/infra/nested/deep", Key: "DEEP_PASS", Value: "********"},
				{Path: "secret/infra/postgres", Key: "DB_PASS", Value: "********"},
				{Path: "secret/infra/redis", Key: "REDIS_PASS", Value: "********"},
			},
		},
		"value search reports the key holding the value": {
			cmd: Cmd{
				SearchFlags: common.SearchFlags{Value: "test-redis"},
				Path:        "secret/",
			},
			want: []match{
				{Path: "secret/infra/redis", Key: "REDIS_PASS", Value: "********"},
				{Path: "secret/infra/redis", Key: "REDIS_URL", Value: "********"},
			},
		},
		"key and value must both match": {
			cmd: Cmd{
				SearchFlags: common.SearchFlags{Key: "DB_PASS", Value: "test-pg"},
				Path:        "secret/",
			},
			want: []match{
				{Path: "secret/infra/postgres", Key: "DB_PASS", Value: "********"},
			},
		},
		"reveal prints values": {
			cmd: Cmd{
				SearchFlags: common.SearchFlags{Key: "REDIS_URL", Reveal: true},
				Path:        "secret/",
			},
			want: []match{
				{Path: "secret/infra/redis", Key: "REDIS_URL", Value: "redis://test-redis.example.com"},
			},
		},
		"ignore case": {
			cmd: Cmd{
				SearchFlags: common.SearchFlags{Key: "redis_url", IgnoreCase: true},
				Path:        "secret/",
			},
			want: []match{
				{Path: "secret/infra/redis", Key: "REDIS_URL", Value: "********"},
			},
		},
		"case sensitive by default": {
			cmd: Cmd{
				SearchFlags: common.SearchFlags{Key: "redis_url"},
				Path:        "secret/",
			},
			want: nil,
		},
		"non-string values are matched as JSON": {
			cmd: Cmd{
				SearchFlags: common.SearchFlags{Value: "sslmode", Reveal: true},
				Path:        "secret/",
			},
			want: []match{
				{Path: "secret/infra/postgres", Key: "OPTIONS", Value: `{"sslmode":"require"}`},
			},
		},
		"numbers are matched as JSON": {
			cmd: Cmd{
				SearchFlags: common.SearchFlags{Value: "5432", Reveal: true},
				Path:        "secret/",
			},
			want: []match{
				{Path: "secret/infra/postgres", Key: "DB_PORT", Value: "5432"},
			},
		},
		"path scopes the search": {
			cmd: Cmd{
				SearchFlags: common.SearchFlags{Key: "PASS"},
				Path:        "secret/infra/nested/",
			},
			want: []match{
				{Path: "secret/infra/nested/deep", Key: "DEEP_PASS", Value: "********"},
			},
		},
		"path can be a single secret": {
			cmd: Cmd{
				SearchFlags: common.SearchFlags{Key: "PASS"},
				Path:        "secret/app",
			},
			want: []match{
				{Path: "secret/app", Key: "DB_PASS", Value: "********"},
			},
		},
		"directory path without trailing slash": {
			cmd: Cmd{
				SearchFlags: common.SearchFlags{Key: "DEEP"},
				Path:        "secret/infra/nested",
			},
			want: []match{
				{Path: "secret/infra/nested/deep", Key: "DEEP_PASS", Value: "********"},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// Vault lists a directory given without a trailing slash as if it had one.
			store := newFakeStore()
			store.dirs["secret/infra/nested"] = store.dirs["secret/infra/nested/"]

			got, err := tt.cmd.search(t.Context(), store)
			assert.NilError(t, err)
			assert.Check(t, cmp.DeepEqual(got, tt.want))
		})
	}
}

func TestSearchPartialFailure(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		failing   map[string]error
		wantFound []match
	}{
		"unreadable secret": {
			failing: map[string]error{"secret/infra/redis": errForbidden},
			wantFound: []match{
				{Path: "secret/app", Key: "DB_PASS", Value: "********"},
				{Path: "secret/infra/nested/deep", Key: "DEEP_PASS", Value: "********"},
				{Path: "secret/infra/postgres", Key: "DB_PASS", Value: "********"},
			},
		},
		"unlistable directory": {
			failing: map[string]error{"secret/infra/": errForbidden},
			wantFound: []match{
				{Path: "secret/app", Key: "DB_PASS", Value: "********"},
			},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			store := newFakeStore()
			store.failing = tt.failing

			cmd := Cmd{
				Key:  "PASS",
				Path: "secret/",
			}

			got, err := cmd.search(t.Context(), store)
			assert.Assert(t, err != nil)
			assert.Check(t, errors.Is(err, errForbidden))
			assert.Check(t, cmp.DeepEqual(got, tt.wantFound))
		})
	}
}

func TestPrintMatches(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	err := printMatches(&out, []match{
		{Path: "secret/app", Key: "DB_PASS", Value: "********"},
		{Path: "secret/infra/redis", Key: "REDIS_URL", Value: "********"},
	})
	assert.NilError(t, err)

	want := "PATH                 KEY         VALUE\n" +
		"secret/app           DB_PASS     ********\n" +
		"secret/infra/redis   REDIS_URL   ********\n"
	assert.Check(t, cmp.Equal(out.String(), want))
}

func TestPrintMatchesEmpty(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	err := printMatches(&out, nil)
	assert.NilError(t, err)
	assert.Check(t, cmp.Equal(out.String(), ""))
}
