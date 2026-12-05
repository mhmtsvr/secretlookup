package vault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/api/cliconfig"
)

const (
	userAgent    = "secretlookup"
	mountsPrefix = "sys/internal/ui/mounts/"
)

// ErrNoToken is returned when neither VAULT_TOKEN nor the Vault token helper provides a token.
var ErrNoToken = errors.New("no Vault token found: authenticate to Vault")

// ErrInvalidToken is returned when Vault rejects the token as invalid or expired.
var ErrInvalidToken = errors.New("invalid or expired Vault token: authenticate to Vault")

// Client is a Vault API client configured the way the vault CLI configures itself:
// address, TLS and namespace come from the VAULT_* environment variables, and the
// token from VAULT_TOKEN or the configured token helper.
type Client struct {
	API *vaultapi.Client
}

func New() (*Client, error) {
	cfg := vaultapi.DefaultConfig()
	if cfg.Error != nil {
		return nil, fmt.Errorf("reading vault configuration: %w", cfg.Error)
	}

	api, err := vaultapi.NewClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating vault client: %w", err)
	}
	api.AddHeader("User-Agent", userAgent)

	if api.Token() == "" {
		helper, err := cliconfig.DefaultTokenHelper()
		if err != nil {
			return nil, fmt.Errorf("creating token helper: %w", err)
		}

		token, err := helper.Get()
		if err != nil {
			return nil, fmt.Errorf("reading token from token helper: %w", err)
		}
		if token == "" {
			return nil, ErrNoToken
		}
		api.SetToken(token)
	}

	return &Client{API: api}, nil
}

// KV resolves the KV secrets engine mounted at path, including whether it is
// version 1 or 2, the same way `vault kv` does.
func (c *Client) KV(ctx context.Context, path string) (*KV, error) {
	path = strings.TrimPrefix(path, "/")

	secret, err := c.API.Logical().ReadWithContext(ctx, mountsPrefix+path)
	err = classify(err)
	if errors.Is(err, ErrInvalidToken) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("looking up mount for %q: %w", path, err)
	}
	if secret == nil {
		return nil, fmt.Errorf("looking up mount for %q: empty response", path)
	}

	mount, _ := secret.Data["path"].(string)
	if mount == "" {
		return nil, fmt.Errorf("no secrets engine mounted for %q", path)
	}

	options, _ := secret.Data["options"].(map[string]any)
	version, _ := options["version"].(string)

	return &KV{
		logical: c.API.Logical(),
		mount:   mount,
		v2:      version == "2",
	}, nil
}

// KV reads secrets from a single KV secrets engine. Paths are the paths a user
// types, such as "secret/infra/redis", for both KV versions.
type KV struct {
	logical *vaultapi.Logical
	mount   string
	v2      bool
}

// List returns the names under path. Directories carry a trailing slash. A path
// that is not a directory has no names.
func (kv *KV) List(ctx context.Context, path string) ([]string, error) {
	secret, err := kv.logical.ListWithContext(ctx, kv.apiPath("metadata/", path))
	if err != nil {
		return nil, fmt.Errorf("listing %q: %w", path, classify(err))
	}
	if secret == nil {
		return nil, nil
	}

	keys, _ := secret.Data["keys"].([]any)
	names := make([]string, 0, len(keys))
	for _, key := range keys {
		name, ok := key.(string)
		if ok {
			names = append(names, name)
		}
	}

	return names, nil
}

// Read returns the key/value pairs of the secret at path, or nil when there is
// no secret there, including when its latest version is deleted.
func (kv *KV) Read(ctx context.Context, path string) (map[string]any, error) {
	secret, err := kv.logical.ReadWithContext(ctx, kv.apiPath("data/", path))
	if err != nil {
		return nil, fmt.Errorf("reading %q: %w", path, classify(err))
	}
	if secret == nil {
		return nil, nil
	}

	if !kv.v2 {
		return secret.Data, nil
	}

	data, _ := secret.Data["data"].(map[string]any)
	return data, nil
}

// apiPath maps a user-facing path to the API path. KV v2 inserts v2Segment
// ("metadata/" to list, "data/" to read) between the mount and the rest of the path.
func (kv *KV) apiPath(v2Segment, path string) string {
	path = strings.TrimPrefix(path, "/")

	rest := strings.TrimPrefix(path, kv.mount)
	if path+"/" == kv.mount {
		rest = ""
	}

	if !kv.v2 {
		return kv.mount + rest
	}
	return kv.mount + v2Segment + rest
}

// classify returns ErrInvalidToken when Vault rejected the token, and err otherwise.
func classify(err error) error {
	var respErr *vaultapi.ResponseError
	if errors.As(err, &respErr) &&
		respErr.StatusCode == http.StatusForbidden &&
		slices.ContainsFunc(respErr.Errors, func(msg string) bool {
			return strings.Contains(msg, "invalid token")
		}) {
		return ErrInvalidToken
	}
	return err
}
