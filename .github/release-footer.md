## Install

Download the archive for your system, and `checksums.txt`, from the files below.
`mailvault` is the command-line client; `mailvaultd` is the server.

```bash
sha256sum --check --ignore-missing checksums.txt   # macOS: shasum -a 256 --check --ignore-missing checksums.txt
tar -xzf mailvault_{{ .Version }}_linux_amd64.tar.gz
./mailvault version                                # v{{ .Version }}
```

With Go installed, the client can also be built from this tag:

```bash
go install github.com/mailvault/mailvault/cmd/mailvault@{{ .Tag }}
```

The server's settings are in `.env.example`, inside its archive, and `docs/running.md`, beside it, takes it from there. The schema needs no separate step: the daemon applies its embedded migrations when it starts.
