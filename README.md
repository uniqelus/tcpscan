# tcpscan

A command-line application for concurrent TCP Connect port scanning across one or more hosts (IPv4, IPv6, DNS).

## Features

- Concurrent TCP Connect scanning with a configurable connection limit.
- Configurable per-connection timeout and cancellation on `SIGINT` or `SIGTERM`.
- IPv4, IPv6, and DNS targets, including DNS names that resolve to multiple IP addresses.
- Individual ports, inclusive port ranges, and combinations of both.
- Validation of hosts, ports, ranges, and scanner options.
- Duplicate host and port elimination.
- `open`, `closed`, `timeout`, `unreachable`, `canceled`, and `error` port states.
- Production code depends only on the Go standard library.

## Requirements

Go 1.25.5 or later.

## Build

```sh
go build -o bin/tcpscan ./cmd/tcpscan
```

Or, with [Task](https://taskfile.dev/):

```sh
task build
```

To install the executable into `GOBIN`:

```sh
go install github.com/uniqelus/tcpscan/cmd/tcpscan@latest
```

## Usage

```text
tcpscan -ports <ports> [options] <host> [host...]
```

Scan several ports on one host:

```sh
./bin/tcpscan -ports 22,80,443 example.com
```

Combine individual ports and ranges and scan several hosts:

```sh
./bin/tcpscan \
  -ports 22,80,443,8000-8010 \
  -concurrency 100 \
  -timeout 500ms \
  192.168.1.10 2001:db8::10 example.com
```

Options:

- `-ports` — required comma-separated list of ports and inclusive ranges.
- `-concurrency` — maximum number of concurrent connections; default `10`.
- `-timeout` — timeout for each connection as a Go duration; default `500ms`.

Each result contains the original host, resolved IP address, port, state, connection duration, and error:

```text
example.com (192.0.2.10):443 state=open duration=18.2ms err=<nil>
```

A DNS name that resolves to several IP addresses is scanned on each address. An unresolved host produces one host-level result with port `0`, state `error`, and `no valid IP addresses parsed` as the error. Different names that resolve to the same IP address and port share a connection attempt but produce separate results.

The process exits with code `0` after a completed scan or after printing help, `1` on an output error, and `2` on invalid command-line arguments. Closed or unreachable ports are scan results and do not change the exit code.

Press `Ctrl+C` to cancel target delivery and active connection attempts.

## Project structure

```text
cmd/tcpscan/       CLI entry point, argument parsing, and output
internal/tcpscan/  Scanner and target-resolution implementation
internal/mocks/    Generated test doubles
```

The implementation is intentionally internal: the executable is the application's public interface.

## Development

Run all tests:

```sh
go test -race ./...
```

Run the linter:

```sh
golangci-lint run ./...
```

Regenerate mocks after changing interfaces:

```sh
task generate
```

Testify is used only for test assertions and generated test doubles, which keep DNS and connection tests deterministic without real network access. Mockery generates those test doubles from the internal package interfaces. Neither tool is used by the production code.
