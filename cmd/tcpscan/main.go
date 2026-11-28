package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/uniqelus/tcpscan/internal/tcpscan"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	exitCode := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(exitCode)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tcpscan", flag.ContinueOnError)
	flags.SetOutput(stderr)

	portSpec := flags.String("ports", "", "comma-separated ports and inclusive ranges (required)")
	concurrency := flags.Int("concurrency", tcpscan.DefaultScannerConcurrency, "maximum concurrent connections")
	connectTimeout := flags.Duration("timeout", tcpscan.DefaultScannerConnectTimeout, "per-connection timeout")
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "Usage: %s -ports <ports> [options] <host> [host...]\n", flags.Name())
		fmt.Fprintln(flags.Output(), "Hosts may be IPv4 addresses, IPv6 addresses, or DNS names.")
		fmt.Fprintln(flags.Output(), "Ports may contain individual values and ranges, for example: 22,80,443,8000-8010.")
		fmt.Fprintln(flags.Output(), "Options:")
		flags.PrintDefaults()
	}

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if flags.NArg() == 0 {
		fmt.Fprintln(stderr, "tcpscan: at least one host is required")
		flags.Usage()
		return 2
	}

	ports, err := parsePortSet(*portSpec)
	if err != nil {
		fmt.Fprintf(stderr, "tcpscan: %v\n", err)
		return 2
	}

	source, err := tcpscan.NewTargetSource(tcpscan.NewHosts(flags.Args()...), ports)
	if err != nil {
		fmt.Fprintf(stderr, "tcpscan: %v\n", err)
		return 2
	}

	scanner, err := tcpscan.NewScanner(
		tcpscan.WithConcurrency(*concurrency),
		tcpscan.WithConnectTimeout(*connectTimeout),
	)
	if err != nil {
		fmt.Fprintf(stderr, "tcpscan: %v\n", err)
		return 2
	}

	for result := range scanner.Scan(ctx, source.Targets(ctx)) {
		if _, err := fmt.Fprintln(stdout, result.String()); err != nil {
			fmt.Fprintf(stderr, "tcpscan: write results: %v\n", err)
			return 1
		}
	}

	return 0
}

func parsePortSet(spec string) (tcpscan.PortSet, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, errors.New("ports are required")
	}

	items := strings.Split(spec, ",")
	sets := make([]tcpscan.PortSet, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		from, to, isRange := strings.Cut(item, "-")

		fromPort, err := strconv.Atoi(strings.TrimSpace(from))
		if err != nil {
			return nil, fmt.Errorf("invalid port %q: %w", item, err)
		}

		if !isRange {
			sets = append(sets, tcpscan.NewPortList(fromPort))
			continue
		}

		toPort, err := strconv.Atoi(strings.TrimSpace(to))
		if err != nil {
			return nil, fmt.Errorf("invalid port range %q: %w", item, err)
		}
		sets = append(sets, tcpscan.NewPortRange(fromPort, toPort))
	}

	if len(sets) == 1 {
		return sets[0], nil
	}
	return tcpscan.NewPortUnion(sets...), nil
}
