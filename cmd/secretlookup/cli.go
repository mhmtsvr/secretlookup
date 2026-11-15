package main

import (
	"github.com/mhmtsvr/secretlookup/pkg/cmd/k8s"
)

type CLI struct {
	Debug bool `short:"d" help:"Enable debug logging"`

	K8s k8s.Cmd `cmd:"" name:"k8s" help:"Search Kubernetes secrets by key name and/or value"`
}
