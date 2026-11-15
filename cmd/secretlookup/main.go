package main

import (
	"context"

	"github.com/alecthomas/kong"
	"github.com/charmbracelet/log"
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
