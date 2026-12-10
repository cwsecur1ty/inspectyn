package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/cwsecur1ty/inspectyn/internal/inventory"
)

// runInventory handles "inspectyn inventory import", which records saved
// reports. It makes no network request.
func runInventory(ctx context.Context, args []string, stdout, stderr io.Writer, now time.Time) int {
	errOut := func(err error) int { fmt.Fprintln(stderr, "inspectyn:", message(err)); return 2 }
	if len(args) > 0 && oneOf(args[0], "--help", "-h", "help") {
		fmt.Fprint(stdout, help)
		return 0
	}
	if len(args) == 0 || args[0] != "import" {
		return errOut(errors.New("use inspectyn inventory import REPORT.json; see inspectyn --help"))
	}
	options := flag.NewFlagSet("inventory import", flag.ContinueOnError)
	options.SetOutput(io.Discard)
	var path string
	var showHelp bool
	options.StringVar(&path, "db", "", "inventory file")
	options.BoolVar(&showHelp, "help", false, "help")
	options.BoolVar(&showHelp, "h", false, "help")
	seen, err := suppliedFlags(args[1:])
	if err != nil {
		return errOut(err)
	}
	// The flag package stops at the first file name; allow flags after it too.
	var files []string
	for rest := args[1:]; ; {
		if err := options.Parse(rest); err != nil {
			return errOut(err)
		}
		if options.NArg() == 0 {
			break
		}
		files = append(files, options.Arg(0))
		rest = options.Args()[1:]
	}
	if showHelp {
		fmt.Fprint(stdout, help)
		return 0
	}
	if len(files) == 0 {
		return errOut(errors.New("name at least one JSON report to import"))
	}
	if path == "" {
		if seen["db"] {
			return errOut(errors.New("--db needs a file"))
		}
		if path, err = inventory.DefaultPath(); err != nil {
			return errOut(err)
		}
	}
	store, err := inventory.Open(ctx, path)
	if err != nil {
		return errOut(err)
	}
	defer store.Close()
	code, candidates := 0, 0
	for _, file := range files {
		data, err := readFile(file, 10<<20)
		if err == nil {
			var summary inventory.ImportSummary
			if summary, err = store.Import(ctx, data, now); err == nil {
				printImport(stdout, file, summary)
				candidates = summary.Candidates
				continue
			}
		}
		code = errOut(fmt.Errorf("%s was not imported: %w", file, err))
	}
	if code == 0 {
		fmt.Fprintf(stdout, "Nothing was contacted or approved. Waiting for review: %s.\nInventory: %s\n", count(candidates, "candidate", "candidates"), path)
	}
	return code
}

func printImport(stdout io.Writer, file string, summary inventory.ImportSummary) {
	parts := []string{}
	for _, item := range []struct {
		kind      inventory.Type
		one, many string
	}{{inventory.Host, "host", "hosts"}, {inventory.Apex, "apex domain", "apex domains"}, {inventory.Address, "address", "addresses"},
		{inventory.Certificate, "certificate", "certificates"}, {inventory.Technology, "technology", "technologies"}, {inventory.Provider, "provider", "providers"},
		{inventory.Vulnerability, "vulnerability candidate", "vulnerability candidates"}, {inventory.Origin, "third-party origin", "third-party origins"}} {
		if number := summary.Added[item.kind]; number > 0 {
			parts = append(parts, count(number, item.one, item.many))
		}
	}
	added := "nothing new"
	if len(parts) > 0 {
		added = "new: " + strings.Join(parts, ", ")
	}
	fmt.Fprintf(stdout, "%s: %s report from %s\n  %s; already known: %d\n", file, summary.Kind, summary.GeneratedAt, added, summary.Known)
	if summary.Incomplete {
		fmt.Fprintln(stdout, "  The report is incomplete. Only what it did observe was recorded.")
	}
}

func count(number int, one, many string) string {
	if number == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", number, many)
}
