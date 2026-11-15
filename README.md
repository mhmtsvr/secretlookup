# secretlookup

Search secrets across secret stores by key name or value.

Supported: Kubernetes (`k8s`).

## Install

```bash
go install github.com/mhmtsvr/secretlookup/cmd/secretlookup@latest
```

## Usage

```bash
secretlookup k8s -k DB_PASS              # search key names
secretlookup k8s -v supersecret          # search values
secretlookup k8s -k DB -v admin          # both must match
secretlookup k8s -k DB_PASS -A           # all namespaces
secretlookup k8s -k DB_PASS -r           # reveal values
```

```
NAMESPACE   SECRET   KEY       VALUE
default     app-db   DB_PASS   ********
```

Values are masked unless `-r` is given. Uses your current kubeconfig context.

## Flags

| Flag | Description |
|------|-------------|
| `-k` | Key name search term (substring, either direction) |
| `-v` | Value search term (substring) |
| `-r` | Reveal values in plaintext |
| `-n` | Namespace (default: current context namespace) |
| `-A` | All namespaces |
| `--context` | Kubeconfig context |
| `-d` | Debug logging |
