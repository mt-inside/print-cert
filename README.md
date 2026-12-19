# print-cert

[![build](https://github.com/mt-inside/print-cert/actions/workflows/test.yaml/badge.svg)](https://github.com/mt-inside/print-cert/actions/workflows/test.yaml)
[![Go Reference](https://pkg.go.dev/badge/github.com/mt-inside/print-cert.svg)](https://pkg.go.dev/github.com/mt-inside/print-cert)
[![Go Report Card](https://goreportcard.com/badge/github.com/mt-inside/print-cert)](https://goreportcard.com/report/github.com/mt-inside/print-cert)

TODO aciinema etc

## Use

Run from container image:
```bash
docker run -t --rm ghcr.io/mt-inside/print-cert:v0.2.2 mt165.co.uk
```

Download single, statically-linked binary
```bash
wget -O print-cert https://github.com/mt-inside/print-cert/releases/download/v0.2.2/print-cert-$(uname -s)-$(uname -m)
chmod u+x print-cert
./print-cert mt165.co.uk
```

Install from source
```bash
go install github.com/mt-inside/print-cert/cmd/print-cert@latest
${GOPATH}/bin/print-cert mt165.co.uk
```

## Configuration

Every option of `print-cert`, `compare`, and `sshfp` can be given as a flag, an environment variable, or in a config file. Highest precedence first:

| Source | Example |
|---|---|
| Flag | `--no-tls`, `--req-header a=b,c=d` |
| Environment variable: the command's prefix, then the option name upper-cased with `-` as `_`. Lists are comma-separated | `PRINTCERT_NO_TLS=true`, `PRINTCERT_REQ_HEADER=a=b,c=d` |
| Config file (YAML, TOML, or JSON), keyed by option name | `no-tls: true` |
| The option's default | |

| Command | Environment variable prefix | Default config file |
|---|---|---|
| `print-cert` | `PRINTCERT_` | `~/.config/print-cert/print-cert.{yaml,yml,toml,json}` |
| `compare` | `COMPARE_` | `~/.config/print-cert/compare.{yaml,yml,toml,json}` |
| `sshfp` | `SSHFP_` | `~/.config/print-cert/sshfp.{yaml,yml,toml,json}` |

The directory is Go's [`os.UserConfigDir`](https://pkg.go.dev/os#UserConfigDir): on Linux `$XDG_CONFIG_HOME`, or `~/.config` if that's unset; on macOS `~/Library/Application Support`; on Windows `%AppData%`. The default file is read if it exists. `--config-file path` (or `PRINTCERT_CONFIG_FILE` etc) reads that file instead, and `--config-file=` reads none.

Example `~/.config/print-cert/print-cert.yaml`:
```yaml
ca: [/etc/pki/internal-ca.pem]
req-header: [x-debug=1]
timeout: 10s
timestamps: rel
body: false
```

Option values are checked whatever their source: an unknown key in a config file, a bad `--timestamps` value, or conflicting options (eg `cert` without `key`, or both `http-11` and `http-2`) are errors.
