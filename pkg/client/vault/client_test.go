package vault

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	vaultapi "github.com/hashicorp/vault/api"
	"gotest.tools/v3/assert"
	"gotest.tools/v3/assert/cmp"
)

// newTestClient serves canned JSON by request path. The API client strips
// trailing slashes from request paths, so the keys have none. Unknown paths
// answer 404, as Vault does for missing secrets.
func newTestClient(t *testing.T, responses map[string]string) *Client {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := responses[r.URL.Path]
		if !ok {
			http.Error(w, `{"errors":[]}`, http.StatusNotFound)
			return
		}
		if body == "invalid token" {
			http.Error(w, `{"errors":["2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n"]}`, http.StatusForbidden)
			return
		}
		if body == "forbidden" {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)

	cfg := vaultapi.DefaultConfig()
	cfg.Address = server.URL
	api, err := vaultapi.NewClient(cfg)
	assert.NilError(t, err)
	api.SetToken("test-token")

	return &Client{API: api}
}

const (
	kvV2Mount = `{"data":{"path":"secret/","options":{"version":"2"}}}`
	kvV1Mount = `{"data":{"path":"kv1/","options":null}}`
)

func TestKVList(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		responses map[string]string
		path      string
		wantNames []string
	}{
		"v2 lists metadata": {
			responses: map[string]string{
				"/v1/sys/internal/ui/mounts/secret/infra": kvV2Mount,
				"/v1/secret/metadata/infra":               `{"data":{"keys":["redis","nested/"]}}`,
			},
			path:      "secret/infra/",
			wantNames: []string{"redis", "nested/"},
		},
		"v2 mount root without trailing slash": {
			responses: map[string]string{
				"/v1/sys/internal/ui/mounts/secret": kvV2Mount,
				"/v1/secret/metadata":               `{"data":{"keys":["infra/"]}}`,
			},
			path:      "secret",
			wantNames: []string{"infra/"},
		},
		"v1 lists the path itself": {
			responses: map[string]string{
				"/v1/sys/internal/ui/mounts/kv1/app": kvV1Mount,
				"/v1/kv1/app":                        `{"data":{"keys":["db"]}}`,
			},
			path:      "kv1/app/",
			wantNames: []string{"db"},
		},
		"secret path is not a directory": {
			responses: map[string]string{
				"/v1/sys/internal/ui/mounts/secret/infra/redis": kvV2Mount,
			},
			path:      "secret/infra/redis",
			wantNames: nil,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := newTestClient(t, tt.responses)

			kv, err := client.KV(t.Context(), tt.path)
			assert.NilError(t, err)

			names, err := kv.List(t.Context(), tt.path)
			assert.NilError(t, err)
			assert.Check(t, cmp.DeepEqual(names, tt.wantNames))
		})
	}
}

func TestKVRead(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		responses map[string]string
		path      string
		wantData  map[string]any
	}{
		"v2 reads nested data": {
			responses: map[string]string{
				"/v1/sys/internal/ui/mounts/secret/infra/redis": kvV2Mount,
				"/v1/secret/data/infra/redis":                   `{"data":{"data":{"REDIS_URL":"redis://test-redis.example.com"},"metadata":{"version":1}}}`,
			},
			path:     "secret/infra/redis",
			wantData: map[string]any{"REDIS_URL": "redis://test-redis.example.com"},
		},
		"v1 keeps a key named data": {
			responses: map[string]string{
				"/v1/sys/internal/ui/mounts/kv1/app/db": kvV1Mount,
				"/v1/kv1/app/db":                        `{"data":{"data":{"nested":"stays"},"DB_PASS":"test-pass"}}`,
			},
			path:     "kv1/app/db",
			wantData: map[string]any{"data": map[string]any{"nested": "stays"}, "DB_PASS": "test-pass"},
		},
		"v2 deleted secret has no data": {
			responses: map[string]string{
				"/v1/sys/internal/ui/mounts/secret/gone": kvV2Mount,
				"/v1/secret/data/gone":                   `{"data":{"data":null,"metadata":{"deletion_time":"2026-01-01T00:00:00Z"}}}`,
			},
			path:     "secret/gone",
			wantData: nil,
		},
		"missing secret has no data": {
			responses: map[string]string{
				"/v1/sys/internal/ui/mounts/secret/missing": kvV2Mount,
			},
			path:     "secret/missing",
			wantData: nil,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := newTestClient(t, tt.responses)

			kv, err := client.KV(t.Context(), tt.path)
			assert.NilError(t, err)

			data, err := kv.Read(t.Context(), tt.path)
			assert.NilError(t, err)
			assert.Check(t, cmp.DeepEqual(data, tt.wantData))
		})
	}
}

func TestKVInvalidToken(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, map[string]string{
		"/v1/sys/internal/ui/mounts/secret": "invalid token",
	})

	_, err := client.KV(t.Context(), "secret/")
	assert.Assert(t, err != nil)
	assert.Check(t, errors.Is(err, ErrInvalidToken))
}

func TestKVPermissionDeniedIsNotInvalidToken(t *testing.T) {
	t.Parallel()

	client := newTestClient(t, map[string]string{
		"/v1/sys/internal/ui/mounts/secret": "forbidden",
	})

	_, err := client.KV(t.Context(), "secret/")
	assert.Assert(t, err != nil)
	assert.Check(t, !errors.Is(err, ErrInvalidToken))
}

func TestKVFailures(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		responses map[string]string
		path      string
		wantKVErr bool
	}{
		"no mount for path": {
			responses: map[string]string{},
			path:      "missing/",
			wantKVErr: true,
		},
		"mount lookup forbidden": {
			responses: map[string]string{
				"/v1/sys/internal/ui/mounts/secret": "forbidden",
			},
			path:      "secret/",
			wantKVErr: true,
		},
		"list forbidden": {
			responses: map[string]string{
				"/v1/sys/internal/ui/mounts/secret": kvV2Mount,
				"/v1/secret/metadata":               "forbidden",
			},
			path:      "secret/",
			wantKVErr: false,
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			client := newTestClient(t, tt.responses)

			kv, err := client.KV(t.Context(), tt.path)
			if tt.wantKVErr {
				assert.Assert(t, err != nil)
				return
			}
			assert.NilError(t, err)

			_, err = kv.List(t.Context(), tt.path)
			assert.Assert(t, err != nil)
		})
	}
}
