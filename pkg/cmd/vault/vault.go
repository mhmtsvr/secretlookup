package vault

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"

	"github.com/charmbracelet/log"

	vaultclient "github.com/mhmtsvr/secretlookup/pkg/client/vault"
	"github.com/mhmtsvr/secretlookup/pkg/cmd/common"
)

// maxConcurrentRequests bounds the requests in flight against Vault.
const maxConcurrentRequests = 8

type Cmd struct {
	common.SearchFlags `embed:""`

	Path string `short:"p" default:"secret/" help:"KV path to search recursively"`
}

// secretStore is the part of a KV secrets engine the search needs.
type secretStore interface {
	List(ctx context.Context, path string) ([]string, error)
	Read(ctx context.Context, path string) (map[string]any, error)
}

type match struct {
	Path  string
	Key   string
	Value string
}

func (c *Cmd) Run(ctx context.Context) error {
	client, err := vaultclient.New()
	if err != nil {
		return err
	}

	store, err := client.KV(ctx, c.Path)
	if err != nil {
		return err
	}

	matches, searchErr := c.search(ctx, store)
	if len(matches) == 0 && searchErr == nil {
		fmt.Fprintln(os.Stderr, "no matches found")
		return nil
	}

	return errors.Join(printMatches(os.Stdout, matches), searchErr)
}

// search walks Cmd.Path and returns the matches sorted by path and key. A path
// that cannot be listed or read does not stop the walk: the matches found
// elsewhere are still returned, along with an error naming every failed path.
func (c *Cmd) search(ctx context.Context, store secretStore) ([]match, error) {
	w := &walker{
		store: store,
		flags: &c.SearchFlags,
		slots: make(chan struct{}, maxConcurrentRequests),
	}

	w.wg.Go(func() { w.walk(ctx, c.Path) })
	w.wg.Wait()

	slices.SortFunc(w.matches, func(a, b match) int {
		return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Key, b.Key))
	})
	slices.SortFunc(w.errs, func(a, b error) int {
		return strings.Compare(a.Error(), b.Error())
	})

	return w.matches, errors.Join(w.errs...)
}

type walker struct {
	store secretStore
	flags *common.SearchFlags
	slots chan struct{}
	wg    sync.WaitGroup

	mu      sync.Mutex
	matches []match
	errs    []error
}

// walk reads path if it is a secret, or searches everything below it if it is a directory.
func (w *walker) walk(ctx context.Context, path string) {
	names, err := w.list(ctx, path)
	if err != nil {
		w.fail(err)
		return
	}

	if len(names) == 0 {
		w.search(ctx, path)
		return
	}

	dir := strings.TrimSuffix(path, "/") + "/"
	for _, name := range names {
		child := dir + name
		w.wg.Go(func() {
			if strings.HasSuffix(name, "/") {
				w.walk(ctx, child)
			} else {
				w.search(ctx, child)
			}
		})
	}
}

func (w *walker) search(ctx context.Context, path string) {
	data, err := w.read(ctx, path)
	if err != nil {
		w.fail(err)
		return
	}

	for key, raw := range data {
		value := stringify(raw)
		if !w.flags.MatchKey(key) || !w.flags.MatchValue(value) {
			continue
		}

		w.mu.Lock()
		w.matches = append(w.matches, match{
			Path:  path,
			Key:   key,
			Value: w.flags.DisplayValue(value),
		})
		w.mu.Unlock()
	}
}

func (w *walker) list(ctx context.Context, path string) ([]string, error) {
	w.slots <- struct{}{}
	defer func() { <-w.slots }()

	log.Debug("Listing", "path", path)
	return w.store.List(ctx, path)
}

func (w *walker) read(ctx context.Context, path string) (map[string]any, error) {
	w.slots <- struct{}{}
	defer func() { <-w.slots }()

	log.Debug("Reading", "path", path)
	return w.store.Read(ctx, path)
}

func (w *walker) fail(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.errs = append(w.errs, err)
}

// stringify renders a secret value for matching and display. KV values can be
// any JSON type, not just strings.
func stringify(value any) string {
	s, ok := value.(string)
	if ok {
		return s
	}

	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(encoded)
}

func printMatches(out io.Writer, matches []match) error {
	if len(matches) == 0 {
		return nil
	}

	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(w, "PATH\tKEY\tVALUE")
	for _, m := range matches {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", m.Path, m.Key, m.Value)
	}
	return w.Flush()
}
