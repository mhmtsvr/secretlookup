package k8s

import (
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	k8sclient "github.com/mhmtsvr/secretlookup/pkg/client/k8s"
	"github.com/mhmtsvr/secretlookup/pkg/cmd/common"
)

type Cmd struct {
	common.SearchFlags `embed:""`

	Namespace     string `short:"n" xor:"ns" help:"Namespace to search (default: current kubeconfig namespace)"`
	AllNamespaces bool   `short:"A" xor:"ns" help:"Search secrets in all namespaces"`
	Context       string `help:"Kubeconfig context to use (default: current context)"`
}

func (c *Cmd) Run(ctx context.Context) error {
	client, err := k8sclient.New(c.Context)
	if err != nil {
		return err
	}

	ns := c.Namespace
	if c.AllNamespaces {
		ns = ""
	} else if ns == "" {
		ns = client.CurrentNamespace()
	}

	secrets, err := client.ListSecrets(ctx, ns)
	if err != nil {
		return err
	}

	var rows [][]string
	for _, s := range secrets {
		for _, key := range slices.Sorted(maps.Keys(s.Data)) {
			raw := string(s.Data[key])

			if c.Key != "" && !matches(key, c.Key) {
				continue
			}
			if c.Value != "" && !strings.Contains(raw, c.Value) {
				continue
			}

			value := "********"
			if c.Reveal {
				value = raw
			}

			rows = append(rows, []string{s.Namespace, s.Name, key, value})
		}
	}

	if len(rows) == 0 {
		fmt.Fprintln(os.Stderr, "no matches found")
		return nil
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 3, ' ', 0)
	fmt.Fprintln(w, "NAMESPACE\tSECRET\tKEY\tVALUE")
	for _, r := range rows {
		fmt.Fprintln(w, strings.Join(r, "\t"))
	}
	return w.Flush()
}

// matches reports whether the key contains the search term,
// or the search term contains the key (e.g. "aaDB_PASS" finds "DB_PASS").
func matches(key, term string) bool {
	return strings.Contains(key, term) || strings.Contains(term, key)
}
