package main

import (
	"context"

	"charm.land/log/v2"
	"github.com/alecthomas/kong"
)

func main() {
	var cli CLI

	kctx := kong.Parse(&cli,
		kong.Name("secretlookup"),
		kong.Description("Search secrets in your system"),
		kong.UsageOnError(),
	)

	if cli.Debug {
		log.SetLevel(log.DebugLevel)
	}

	ctx := context.Background()
	kctx.BindTo(ctx, (*context.Context)(nil))
	err := kctx.Run()
	kctx.FatalIfErrorf(err)
}
