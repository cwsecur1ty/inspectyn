// Package intelupdate downloads CISA KEV and FIRST EPSS snapshots into a local
// cache. It is the only package that fetches intelligence, and only the
// "inspectyn intel update" command uses it: scans read the cached files
// through package intel and make no request for them.
package intelupdate

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cwsecur1ty/inspectyn/internal/intel"
)

// Official download locations, checked on 2026-12-10. docs/usage.md cites the
// pages that publish them.
const (
	KEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

const (
	ManifestSchema = "inspectyn-intel-cache.v1"
	requestTimeout = 2 * time.Minute
	maxRedirects   = 3
	maxManifest    = 64 << 10
)

// Source is one file to download. Limit caps the download and, for a
// compressed file, what it expands to.
type Source struct {
	Kind, Name, URL, File string
	Limit                 int64
}

// Entry describes one cached file. SHA256 and Bytes are those of the file on
// disk, so they match what a scan report records for the same file.
type Entry struct {
	Kind         string `json:"kind"`
	File         string `json:"file"`
	URL          string `json:"url"`
	RetrievedAt  string `json:"retrievedAt"`
	SHA256       string `json:"sha256"`
	Bytes        int    `json:"bytes"`
	Entries      int    `json:"entries"`
	Version      string `json:"version,omitempty"`
	SnapshotDate string `json:"snapshotDate,omitempty"`
}

type Manifest struct {
	Schema string  `json:"schema"`
	Files  []Entry `json:"files"`
}

// Result reports one source. When Err is set, the cached copy is unchanged.
type Result struct {
	Source Source
	Entry  Entry
	Err    error
}

type Updater struct {
	Client    *http.Client
	Sources   []Source
	UserAgent string
	Now       func() time.Time
}

// New returns an updater for the official sources.
func New(userAgent string) *Updater {
	return &Updater{
		Client: &http.Client{Timeout: requestTimeout, Transport: &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			DialContext:            (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    15 * time.Second,
			ResponseHeaderTimeout:  30 * time.Second,
			MaxResponseHeaderBytes: 32 << 10,
			ForceAttemptHTTP2:      true,
			// Keep the size caps and hashes about the bytes that were sent.
			DisableCompression: true,
		}},
		Sources: []Source{
			{Kind: intel.KindKEV, Name: "CISA KEV", URL: KEVURL, File: intel.CacheKEV, Limit: intel.MaxKEVBytes},
			{Kind: intel.KindEPSS, Name: "FIRST EPSS", URL: EPSSURL, File: intel.CacheEPSS, Limit: intel.MaxEPSSBytes},
		},
		UserAgent: userAgent,
		Now:       time.Now,
	}
}

// DefaultDir is the cache used when the user names no directory.
func DefaultDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", errors.New("no user cache directory was found; choose one with --dir")
	}
	return filepath.Join(base, "inspectyn", "intel"), nil
}

// Update refreshes each source in turn. Sources are independent: one that
// fails keeps its cached copy and manifest entry while the others update. The
// returned error covers the cache itself; per-source errors are in the results.
func (u *Updater) Update(ctx context.Context, dir string) ([]Result, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("the intel cache directory could not be created: %w", err)
	}
	client := *u.Client
	client.CheckRedirect = checkRedirect
	manifest := readManifest(dir)
	results, changed := make([]Result, 0, len(u.Sources)), false
	for _, source := range u.Sources {
		result := Result{Source: source}
		result.Entry, result.Err = u.updateOne(ctx, &client, dir, source)
		if result.Err == nil {
			manifest.set(result.Entry)
			changed = true
		}
		results = append(results, result)
	}
	if changed {
		data, err := json.MarshalIndent(manifest, "", "  ")
		if err == nil {
			err = writeAtomic(dir, intel.CacheManifest, append(data, '\n'))
		}
		if err != nil {
			return results, fmt.Errorf("the intel cache manifest could not be written: %w", err)
		}
	}
	return results, nil
}

func (u *Updater) updateOne(ctx context.Context, client *http.Client, dir string, source Source) (Entry, error) {
	data, err := u.download(ctx, client, source)
	if err != nil {
		return Entry{}, err
	}
	// Nothing reaches the cache until the loader that scans use accepts it.
	parsed, err := intel.Parse(source.Kind, data)
	if err != nil {
		return Entry{}, fmt.Errorf("the download is not a valid %s file: %w", source.Name, err)
	}
	if parsed.Entries == 0 {
		return Entry{}, errors.New("the download has no entries")
	}
	if err := writeAtomic(dir, source.File, data); err != nil {
		return Entry{}, fmt.Errorf("the cached file could not be replaced: %w", err)
	}
	return Entry{Kind: source.Kind, File: source.File, URL: source.URL, RetrievedAt: u.Now().UTC().Format(time.RFC3339),
		SHA256: parsed.SHA256, Bytes: parsed.Bytes, Entries: parsed.Entries, Version: parsed.Version, SnapshotDate: parsed.SnapshotDate}, nil
}

func (u *Updater) download(ctx context.Context, client *http.Client, source Source) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil || request.URL.Scheme != "https" || request.URL.Host == "" {
		return nil, errors.New("the source URL must use HTTPS")
	}
	request.Header.Set("User-Agent", u.UserAgent)
	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("the request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered with HTTP status %d", response.StatusCode)
	}
	data, err := readCapped(response.Body, source.Limit)
	if err != nil {
		return nil, fmt.Errorf("the download failed: %w", err)
	}
	if !bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
		return data, nil
	}
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err == nil {
		data, err = readCapped(reader, source.Limit)
	}
	if err != nil {
		return nil, fmt.Errorf("the download could not be decompressed: %w", err)
	}
	return data, nil
}

func readCapped(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d MiB", limit>>20)
	}
	return data, nil
}

// checkRedirect keeps a download on the official host. FIRST's stable EPSS URL
// redirects to that day's file on the same host.
func checkRedirect(request *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return errors.New("too many redirects")
	}
	if request.URL.Scheme != "https" || !strings.EqualFold(request.URL.Host, via[0].URL.Host) {
		return errors.New("redirected away from the official HTTPS host")
	}
	return nil
}

// readManifest returns an empty manifest when there is none to keep. It is a
// record of past downloads, so an unreadable one must not block a new one.
func readManifest(dir string) *Manifest {
	empty := &Manifest{Schema: ManifestSchema, Files: []Entry{}}
	file, err := os.Open(filepath.Join(dir, intel.CacheManifest))
	if err != nil {
		return empty
	}
	defer file.Close()
	data, err := readCapped(file, maxManifest)
	if err != nil {
		return empty
	}
	manifest := &Manifest{}
	if json.Unmarshal(data, manifest) != nil || manifest.Schema != ManifestSchema {
		return empty
	}
	return manifest
}

func (m *Manifest) set(entry Entry) {
	for i := range m.Files {
		if m.Files[i].Kind == entry.Kind {
			m.Files[i] = entry
			return
		}
	}
	m.Files = append(m.Files, entry)
}

// writeAtomic replaces a file through a temporary file in the same directory,
// so a reader sees the old contents or the new ones and never a mixture.
func writeAtomic(dir, name string, data []byte) error {
	file, err := os.CreateTemp(dir, "."+name+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name()) // does nothing once the rename succeeds
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(dir, name))
}
