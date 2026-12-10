package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/cwsecur1ty/inspectyn/internal/intelupdate"
)

// runIntel handles "inspectyn intel update", the only command that downloads
// intelligence.
func runIntel(ctx context.Context, args []string, stdout, stderr io.Writer, updater *intelupdate.Updater) int {
	errOut := func(err error) int { fmt.Fprintln(stderr, "inspectyn:", message(err)); return 2 }
	if len(args) > 0 && oneOf(args[0], "--help", "-h", "help") {
		fmt.Fprint(stdout, help)
		return 0
	}
	if len(args) == 0 || args[0] != "update" {
		return errOut(errors.New("use inspectyn intel update; see inspectyn --help"))
	}
	options := flag.NewFlagSet("intel update", flag.ContinueOnError)
	options.SetOutput(io.Discard)
	var dir string
	var showHelp bool
	options.StringVar(&dir, "dir", "", "cache directory")
	options.BoolVar(&showHelp, "help", false, "help")
	options.BoolVar(&showHelp, "h", false, "help")
	seen, err := suppliedFlags(args[1:])
	if err != nil {
		return errOut(err)
	}
	if err := options.Parse(args[1:]); err != nil {
		return errOut(err)
	}
	if showHelp {
		fmt.Fprint(stdout, help)
		return 0
	}
	if options.NArg() != 0 {
		return errOut(errors.New("unexpected positional argument"))
	}
	if dir == "" {
		if seen["dir"] {
			return errOut(errors.New("--dir needs a directory"))
		}
		if dir, err = intelupdate.DefaultDir(); err != nil {
			return errOut(err)
		}
	}
	results, err := updater.Update(ctx, dir)
	code := 0
	for _, result := range results {
		if result.Err != nil {
			code = errOut(fmt.Errorf("%s was not updated and any cached copy is unchanged: %w", result.Source.Name, result.Err))
			continue
		}
		entry := result.Entry
		fmt.Fprintf(stdout, "%s: %d entries, snapshot %s, %d bytes, sha256 %s\n", result.Source.Name, entry.Entries, orUnknown(entry.SnapshotDate), entry.Bytes, entry.SHA256)
	}
	if err != nil {
		code = errOut(err)
	}
	if code == 0 {
		fmt.Fprintf(stdout, "Saved to %s\nUse it with: inspectyn scan --intel-dir \"%s\"\n", dir, dir)
	}
	return code
}

func orUnknown(value string) string {
	if value == "" {
		return "date unknown"
	}
	return value
}
