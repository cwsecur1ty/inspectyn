package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cwsecur1ty/inspectyn/internal/inspect"
	"github.com/cwsecur1ty/inspectyn/internal/intel"
	"github.com/cwsecur1ty/inspectyn/internal/webkit"
)

const help = `Inspectyn local web interface

Usage:
  inspectyn-web --cli ./inspectyn
  inspectyn-web --cli ./inspectyn.exe --port 8788

Options:
  --cli           Native Inspectyn executable (default: sibling binary, then PATH)
  --port          Local HTTP port, 0-65535 (default 8788; 0 chooses a free port)
  --kev           Local CISA KEV catalogue JSON offered to runs as threat context
  --epss          Local FIRST EPSS CSV offered to runs as threat context
  --intel         Local exploited-tech.v1 feed JSON offered to runs
  --intel-dir     Directory kept by inspectyn intel update; loads KEV, EPSS and
                  any exploited-tech.json in it. The flags above override it
  --intel-max-age Days before an intel snapshot is flagged stale (default 14)
  --help          Show help

Open the printed URL in your browser. Ctrl+C stops the server and active run.
Listens on 127.0.0.1 only. The latest 10 runs are kept in memory until exit.
Intel files are read locally and re-read by each run; nothing is downloaded.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "inspectyn-web:", err)
		os.Exit(2)
	}
}

func run(ctx context.Context, args []string, stdout io.Writer) error {
	options := flag.NewFlagSet("inspectyn-web", flag.ContinueOnError)
	options.SetOutput(io.Discard)
	cliPath := options.String("cli", "", "Inspectyn executable")
	port := options.Int("port", 8788, "local port")
	kevPath := options.String("kev", "", "KEV catalogue")
	epssPath := options.String("epss", "", "EPSS scores")
	feedPath := options.String("intel", "", "exploited-tech.v1 feed")
	intelDir := options.String("intel-dir", "", "intel cache directory")
	intelMaxAge := options.Int("intel-max-age", 0, "stale intel threshold")
	showHelp := options.Bool("help", false, "help")
	options.BoolVar(showHelp, "h", false, "help")
	if err := options.Parse(args); err != nil {
		return err
	}
	if *showHelp {
		_, err := fmt.Fprint(stdout, help)
		return err
	}
	if options.NArg() != 0 || *port < 0 || *port > 65535 {
		return errors.New("use --cli and a --port from 0 to 65535; see --help")
	}
	runner, err := webkit.NewCLIRunner(*cliPath)
	if err != nil {
		return err
	}
	config, err := intelConfig(*kevPath, *epssPath, *feedPath, *intelDir, *intelMaxAge)
	if err != nil {
		return err
	}
	if config != nil {
		set, err := intel.Load(intel.Paths{KEV: config.KEV, EPSS: config.EPSS, Feed: config.Feed, MaxAgeDays: config.MaxAgeDays}, time.Now().UTC())
		if err != nil {
			return err
		}
		runner.SetIntel(*config, set.Sources)
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(*port)))
	if err != nil {
		return fmt.Errorf("could not listen on the local port; try --port 0: %w", err)
	}
	defer listener.Close()
	app, err := webkit.NewServer(ctx, runner, runner.Version(), listener.Addr().String())
	if err != nil {
		return err
	}
	defer app.Close()
	server := &http.Server{Handler: app, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 * 1024}
	finished := make(chan error, 1)
	go func() { finished <- server.Serve(listener) }()
	intelLine := "Threat intel: none loaded"
	if sources := runner.IntelSources(); len(sources) > 0 {
		names := make([]string, len(sources))
		for i, source := range sources {
			names[i] = source.Kind + " " + source.File
			if source.Stale {
				names[i] += " (stale)"
			}
		}
		intelLine = "Threat intel: " + strings.Join(names, ", ")
	}
	if _, err := fmt.Fprintf(stdout, "Inspectyn web: http://%s\nCLI version: %s\n%s\nPress Ctrl+C to stop.\n", listener.Addr(), runner.Version(), intelLine); err != nil {
		_ = server.Close()
		return err
	}
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
			return err
		}
		return nil
	case err := <-finished:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// intelConfig resolves the intel flags to absolute paths, or returns nil when
// none were given. A file named on its own replaces the one in the directory.
func intelConfig(kev, epss, feed, dir string, maxAge int) (*inspect.IntelConfig, error) {
	var paths intel.Paths
	if dir != "" {
		cached, err := intel.CachePaths(dir)
		if err != nil {
			return nil, err
		}
		paths = cached
	}
	config := &inspect.IntelConfig{MaxAgeDays: maxAge}
	for _, item := range []struct {
		flag, cached string
		target       *string
	}{{kev, paths.KEV, &config.KEV}, {epss, paths.EPSS, &config.EPSS}, {feed, paths.Feed, &config.Feed}} {
		path := item.cached
		if item.flag != "" {
			path = item.flag
		}
		if path == "" {
			continue
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, errors.New("invalid intel file path")
		}
		*item.target = absolute
	}
	if config.KEV == "" && config.EPSS == "" && config.Feed == "" {
		if maxAge != 0 {
			return nil, errors.New("--intel-max-age needs --kev, --epss, --intel or --intel-dir")
		}
		return nil, nil
	}
	return config, nil
}
