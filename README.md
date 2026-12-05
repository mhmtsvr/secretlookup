# secretlookup

Search secrets across secret stores by key name or value.

Supported: Kubernetes (`k8s`), HashiCorp Vault KV (`vault`).

## Install

```bash
go install github.com/mhmtsvr/secretlookup/cmd/secretlookup@latest
```

## Usage

### Kubernetes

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

### Vault

```bash
secretlookup vault -k DB_PASS                 # search key names under secret/
secretlookup vault -v supersecret             # search values
secretlookup vault -k DB -v admin             # both must match
secretlookup vault -k db_pass -i              # ignore case
secretlookup vault -p secret/infra/ -k REDIS  # search below another path
```

```
PATH                KEY       VALUE
secret/infra/db     DB_PASS   ********
```

Authenticate to Vault beforehand. Uses `VAULT_ADDR` and the token from `VAULT_TOKEN` or the Vault token helper.

## Flags

| Flag | Description |
|------|-------------|
| `-k` | Key name search term (substring, either direction) |
| `-v` | Value search term (substring) |
| `-r` | Reveal values in plaintext |
| `-i` | Match search terms case-insensitively |
| `-n` | Namespace (`k8s` only; default: current context namespace) |
| `-A` | All namespaces (`k8s` only) |
| `--context` | Kubeconfig context (`k8s` only) |
| `-p` | KV path to search recursively (`vault` only; default: `secret/`) |
| `-d` | Debug logging |
