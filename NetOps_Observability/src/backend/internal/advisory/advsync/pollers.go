// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advsync

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/csv"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/advisory/ciscolisting"
	"netops/backend/internal/advisory/corpus"
	"netops/backend/internal/advisory/csaf"
	"netops/backend/internal/advisory/cverecord"
	"netops/backend/internal/advisory/jsonguard"
	"netops/backend/internal/advisory/kev"
)

// pollers.go — one poller per source kind. Every poller:
//
//   - reads its index conditionally (ETag / Last-Modified) and stops on 304
//     when nothing is left from an earlier run;
//   - decides which documents are DUE from the persisted per-document stamp
//     (never re-downloads an unchanged document);
//   - processes at most opts.MaxDocsPerRun documents, recent first, and
//     reports the rest as Backlog so the scheduler continues soon;
//   - aborts the run on an UNREACHABLE answer (the source is marked
//     unreachable; documents already written stay; nothing is deleted);
//   - treats one bad document (404, invalid, digest mismatch) as that
//     document's failure, recorded, not the source's.

// Per-document and per-index byte caps.
const (
	maxDocBytes     = 16 << 20
	maxIndexBytes   = 8 << 20
	maxSidecarBytes = 4 << 10
	maxFeedBytes    = 8 << 20
	maxListingBytes = 8 << 20
	maxIndexRows    = 100_000
	maxFeedItems    = 1_000
	maxListingPages = 120
	maxCVEDelta     = 5_000
	checkpointEvery = 50
)

// pollEnv is the shared context the pollers run in.
type pollEnv struct {
	f     *Fetcher
	store *corpus.FileStore
	now   func() time.Time
	// maxDocs bounds documents per run; backfillYears is the recent window
	// (by the CSAF directory's year folder) fetched before anything older.
	maxDocs       int
	backfillYears int

	// checkpoint persists a source's progress mid-run (every checkpointEvery
	// documents), so a crash in a long backfill repeats little work.
	checkpoint func(id string, st SourceState)

	mu      sync.Mutex
	kev     *kev.Catalog
	listing map[string]map[string]ciscolisting.Publication // corpus source → listing index
}

func (e *pollEnv) kevCatalog() *kev.Catalog {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.kev
}

func (e *pollEnv) listingFor(corpusSource string) map[string]ciscolisting.Publication {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.listing[corpusSource]
}

// errUnreachable reports whether a DOCUMENT error should end the whole run.
// A refused document link (one a feed named outside the fetch_prefixes) is
// that document's failure — the feed is hostile or wrong about one item, the
// source is still reachable. An index that cannot be read fails the run
// before any document is considered.
func errUnreachable(err error) bool {
	switch ClassOf(err) {
	case ClassUnreachable, ClassStorage:
		return true
	}
	return false
}

func storageErr(err error) error {
	return &FetchError{Class: ClassStorage, Reason: err.Error()}
}

// ── CSAF directory (changes.csv / index.txt) ─────────────────────────────────

type indexRow struct {
	path  string
	stamp string // changes.csv timestamp; "" for index.txt
	year  int
}

var csafPathRe = regexp.MustCompile(`^[0-9]{4}/[A-Za-z0-9][A-Za-z0-9._+-]{0,190}\.json$`)

// parseChangesCSV reads "path,timestamp" rows (quoted or not, CSAF 2.0
// §7.1.15). Rows that are not a <year>/<file>.json path are dropped.
func parseChangesCSV(body []byte) ([]indexRow, error) {
	r := csv.NewReader(bytes.NewReader(body))
	r.FieldsPerRecord, r.LazyQuotes, r.ReuseRecord = -1, true, true
	var out []indexRow
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, &FetchError{Class: ClassInvalid, Reason: "changes.csv: " + err.Error()}
		}
		if len(rec) < 2 {
			continue
		}
		p, ts := strings.TrimSpace(rec[0]), strings.TrimSpace(rec[1])
		if !csafPathRe.MatchString(p) || ts == "" || len(ts) > 40 {
			continue
		}
		y, _ := strconv.Atoi(p[:4]) // #nosec G104 -- the regexp guarantees four digits
		out = append(out, indexRow{path: p, stamp: ts, year: y})
		if len(out) > maxIndexRows {
			return nil, &FetchError{Class: ClassInvalid, Reason: "changes.csv: too many rows"}
		}
	}
	return out, nil
}

// parseIndexTxt reads one path per line (CSAF 2.0 §7.1.13).
func parseIndexTxt(body []byte) ([]indexRow, error) {
	var out []indexRow
	for _, line := range strings.Split(string(body), "\n") {
		p := strings.TrimSpace(line)
		if !csafPathRe.MatchString(p) {
			continue
		}
		y, _ := strconv.Atoi(p[:4]) // #nosec G104 -- the regexp guarantees four digits
		out = append(out, indexRow{path: p, year: y})
		if len(out) > maxIndexRows {
			return nil, &FetchError{Class: ClassInvalid, Reason: "index.txt: too many rows"}
		}
	}
	return out, nil
}

// runCSAFDir polls a CSAF provider directory.
func (e *pollEnv) runCSAFDir(ctx context.Context, src Source, st *SourceState) (RunStats, error) {
	var stats RunStats
	// index.txt carries no per-row timestamps: new paths are fetched every
	// run, and every listed document is re-checked for a content change once
	// per SWEEP (the profile's cadence, e.g. weekly), identified by Cursor.
	newCycle := false
	if src.Index == "index_txt" && st.Backlog == 0 {
		started, perr := time.Parse(time.RFC3339, st.Cursor)
		newCycle = perr != nil || e.now().Sub(started) >= max(src.SweepEvery, time.Hour)
	}
	indexName := "changes.csv"
	if src.Index == "index_txt" {
		indexName = "index.txt"
	}
	base, err := url.Parse(src.URL)
	if err != nil {
		return stats, &FetchError{Class: ClassRefused, URL: src.URL, Reason: "unparseable source URL"}
	}
	indexURL := base.JoinPath(indexName).String()
	body, changed, err := e.getIndex(ctx, src, st, indexURL, ExpectText, maxIndexBytes)
	if err != nil {
		return stats, err
	}
	if !changed && st.Backlog == 0 && !(src.Index == "index_txt" && newCycle) {
		return stats, nil
	}
	if body == nil { // 304 but work remains: read it unconditionally
		resp, err := e.f.Get(ctx, Request{URL: indexURL, Prefixes: indexPrefixes(src), MaxBytes: maxIndexBytes, Expect: ExpectText})
		if err != nil {
			return stats, err
		}
		body = resp.Body
	}
	var rows []indexRow
	if src.Index == "index_txt" {
		rows, err = parseIndexTxt(body)
		// A document is due when it is new, or once per sweep; it is written
		// only when its content materially changed.
		if newCycle {
			st.Cursor = e.now().UTC().Format(time.RFC3339)
		}
		for i := range rows {
			rows[i].stamp = "sweep:" + st.Cursor
			if _, known := st.Seen[rows[i].path]; known && !newCycle {
				rows[i].stamp = st.Seen[rows[i].path]
			}
		}
	} else {
		rows, err = parseChangesCSV(body)
	}
	if err != nil {
		return stats, err
	}
	stats.Listed = len(rows)
	if st.Seen == nil {
		st.Seen = map[string]string{}
	}
	present := make(map[string]bool, len(rows))
	var due []indexRow
	for _, r := range rows {
		present[r.path] = true
		if st.Seen[r.path] != r.stamp {
			due = append(due, r)
		}
	}
	for k := range st.Seen { // forget documents the index no longer lists
		if !present[k] {
			delete(st.Seen, k)
		}
	}
	stats.Due = len(due)
	recentFrom := e.now().UTC().Year() - e.backfillYears
	sort.SliceStable(due, func(i, j int) bool {
		ri, rj := due[i].year >= recentFrom, due[j].year >= recentFrom
		if ri != rj {
			return ri
		}
		if due[i].stamp != due[j].stamp {
			return due[i].stamp > due[j].stamp
		}
		return due[i].path > due[j].path
	})
	listing := e.listingFor(src.Corpus)
	for i, r := range due {
		if i >= e.maxDocs {
			stats.Deferred = len(due) - i
			for _, rest := range due[i:] {
				if rest.year >= recentFrom {
					stats.DeferredRecent++
				}
			}
			break
		}
		if err := ctx.Err(); err != nil {
			stats.Deferred = len(due) - i
			return stats, &FetchError{Class: ClassUnreachable, URL: src.URL, Reason: "cancelled"}
		}
		docURL := base.JoinPath(r.path).String()
		written, err := e.fetchCSAF(ctx, src, docURL, true, listing)
		stats.Fetched++
		if e.checkpoint != nil && stats.Fetched%checkpointEvery == 0 {
			e.checkpoint(src.ID, *st)
		}
		switch {
		case err == nil:
			if written {
				stats.Written++
			} else {
				stats.Skipped++
			}
			st.Seen[r.path] = r.stamp
		case errUnreachable(err):
			stats.Deferred = len(due) - i
			return stats, err
		default:
			// One bad document: recorded, and not retried until its stamp
			// changes (a permanently broken document must not pin the source).
			stats.Failed++
			st.Seen[r.path] = r.stamp
		}
	}
	return stats, nil
}

// indexPrefixes are the prefixes an INDEX fetch may use: the documents'
// fetch_prefixes plus the source URL itself (a feed often lives outside the
// directory its items link to; the URL was validated https by the profile
// loader and is fixed data, not something a feed handed us).
func indexPrefixes(src Source) []string {
	return append(append([]string(nil), src.Prefixes...), src.URL)
}

// getIndex does the conditional GET of an index. body == nil && !changed
// means 304.
func (e *pollEnv) getIndex(ctx context.Context, src Source, st *SourceState, u string, exp Expect, max int64) ([]byte, bool, error) {
	if st.Validators == nil {
		st.Validators = map[string]Validator{}
	}
	v := st.Validators[u]
	resp, err := e.f.Get(ctx, Request{URL: u, Prefixes: indexPrefixes(src), ETag: v.ETag, LastModified: v.LastModified, MaxBytes: max, Expect: exp})
	if err != nil {
		return nil, false, err
	}
	if resp.NotModified {
		return nil, false, nil
	}
	sum := sha512.Sum512(resp.Body)
	h := hex.EncodeToString(sum[:])
	changed := h != v.Hash
	st.Validators[u] = Validator{ETag: resp.ETag, LastModified: resp.LastModified, Hash: h}
	return resp.Body, changed, nil
}

// fetchCSAF downloads, verifies, normalizes, enriches and stores one CSAF
// document. It reports whether the corpus changed.
func (e *pollEnv) fetchCSAF(ctx context.Context, src Source, docURL string, sidecar bool, listing map[string]ciscolisting.Publication) (bool, error) {
	resp, err := e.f.Get(ctx, Request{URL: docURL, Prefixes: src.Prefixes, MaxBytes: maxDocBytes, Expect: ExpectJSON})
	if err != nil {
		return false, err
	}
	var side []byte
	if sidecar {
		sr, err := e.f.Get(ctx, Request{URL: docURL + ".sha512", Prefixes: src.Prefixes, MaxBytes: maxSidecarBytes, Expect: ExpectText})
		switch {
		case err == nil:
			side = sr.Body
		case ClassOf(err) == ClassNotFound:
			// The provider publishes no digest for this file: recorded as
			// not-published, not as a failure.
		default:
			return false, err
		}
	}
	integ, err := corpus.VerifySHA512(resp.Body, side)
	if err != nil {
		return false, &FetchError{Class: ClassInvalid, URL: docURL, Reason: err.Error()}
	}
	doc, err := csaf.Parse(resp.Body)
	if err != nil {
		return false, &FetchError{Class: ClassInvalid, URL: docURL, Reason: err.Error()}
	}
	adv, err := corpus.FromCSAF(doc, corpus.SourceMeta{Source: src.Corpus, Integrity: integ})
	if err != nil {
		return false, &FetchError{Class: ClassInvalid, URL: docURL, Reason: err.Error()}
	}
	corpus.ApplyKEV(&adv, e.kevCatalog())
	corpus.ApplyCiscoListing(&adv, listing)
	return writeIfChanged(ctx, e.store, adv)
}

// writeIfChanged upserts next unless the stored record is newer (stale) or
// would not materially change. A re-stamped revision date or a new document
// hash alone is NOT a change (a provider that re-stamps every document daily
// must not rewrite the corpus daily).
func writeIfChanged(ctx context.Context, store corpus.Store, next corpus.Advisory) (bool, error) {
	prev, ok, err := store.Get(ctx, next.Source, next.ID)
	if err != nil && !errors.Is(err, corpus.ErrCorrupt) {
		return false, storageErr(err)
	}
	if ok {
		merged := corpus.Merge(prev, next)
		same, err := materiallyEqual(prev, merged)
		if err != nil {
			return false, storageErr(err)
		}
		if same {
			return false, nil
		}
	}
	if err := corpus.Upsert(ctx, store, next); err != nil {
		if errors.Is(err, corpus.ErrStale) {
			return false, nil
		}
		if errors.Is(err, corpus.ErrInvalidID) || errors.Is(err, corpus.ErrCorrupt) || errors.Is(err, corpus.ErrUnknownSource) {
			return false, &FetchError{Class: ClassInvalid, Reason: err.Error()}
		}
		return false, storageErr(err)
	}
	return true, nil
}

func materiallyEqual(a, b corpus.Advisory) (bool, error) {
	a.Updated, b.Updated = "", ""
	a.Integrity.SHA512, b.Integrity.SHA512 = "", ""
	ea, err := corpus.Encode(a)
	if err != nil {
		return false, err
	}
	eb, err := corpus.Encode(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(ea, eb), nil
}

// ── RSS → CSAF ───────────────────────────────────────────────────────────────

type rssItem struct {
	guid  string
	links []string
	stamp string
}

// parseRSS extracts each item's guid, every link-like value (the item link,
// the guid, and any namespaced "link" element such as <csaf:link>) and a
// content stamp (a hash of the item's raw XML, so a revised item is due
// again).
func parseRSS(body []byte) ([]rssItem, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	dec.Entity = xml.HTMLEntity
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	var (
		out   []rssItem
		cur   *rssItem
		raw   strings.Builder
		field string
		depth int
	)
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, &FetchError{Class: ClassInvalid, Reason: "feed: " + err.Error()}
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > 32 {
				return nil, &FetchError{Class: ClassInvalid, Reason: "feed nests too deep"}
			}
			name := strings.ToLower(t.Name.Local)
			if name == "item" || name == "entry" {
				cur = &rssItem{}
				raw.Reset()
				continue
			}
			if cur != nil {
				field = name
				raw.WriteString("<" + name + ">")
				if name == "link" {
					for _, a := range t.Attr {
						if strings.EqualFold(a.Name.Local, "href") {
							cur.links = append(cur.links, strings.TrimSpace(a.Value))
						}
					}
				}
			}
		case xml.EndElement:
			depth--
			name := strings.ToLower(t.Name.Local)
			if (name == "item" || name == "entry") && cur != nil {
				sum := sha512.Sum512([]byte(raw.String()))
				cur.stamp = hex.EncodeToString(sum[:16])
				out = append(out, *cur)
				cur = nil
				if len(out) > maxFeedItems {
					return nil, &FetchError{Class: ClassInvalid, Reason: "feed: too many items"}
				}
				continue
			}
			field = ""
		case xml.CharData:
			if cur == nil {
				continue
			}
			text := strings.TrimSpace(string(t))
			if raw.Len() < 64<<10 {
				raw.WriteString(text)
			}
			switch field {
			case "guid", "id":
				cur.guid = text
				cur.links = append(cur.links, text)
			case "link":
				if text != "" {
					cur.links = append(cur.links, text)
				}
			}
		}
	}
	return out, nil
}

// csafLink picks the item's CSAF document: the first link that is a .json
// URL under the source's fetch_prefixes.
func csafLink(it rssItem, prefixes []string) string {
	for _, l := range it.links {
		u, err := url.Parse(l)
		if err != nil || !strings.HasSuffix(strings.ToLower(u.Path), ".json") {
			continue
		}
		if Allowed(l, prefixes) {
			return l
		}
	}
	return ""
}

// runRSSCSAF polls an RSS feed whose items link per-advisory CSAF documents.
func (e *pollEnv) runRSSCSAF(ctx context.Context, src Source, st *SourceState) (RunStats, error) {
	var stats RunStats
	body, changed, err := e.getIndex(ctx, src, st, src.URL, ExpectXML, maxFeedBytes)
	if err != nil {
		return stats, err
	}
	if !changed && st.Backlog == 0 {
		return stats, nil
	}
	if body == nil {
		resp, err := e.f.Get(ctx, Request{URL: src.URL, Prefixes: indexPrefixes(src), MaxBytes: maxFeedBytes, Expect: ExpectXML})
		if err != nil {
			return stats, err
		}
		body = resp.Body
	}
	items, err := parseRSS(body)
	if err != nil {
		return stats, err
	}
	stats.Listed = len(items)
	if st.Seen == nil {
		st.Seen = map[string]string{}
	}
	type dueItem struct{ key, link, stamp string }
	var due []dueItem
	for _, it := range items {
		link := csafLink(it, src.Prefixes)
		if link == "" {
			stats.Skipped++ // an item with no CSAF document under the prefixes
			continue
		}
		if st.Seen[link] != it.stamp {
			due = append(due, dueItem{key: link, link: link, stamp: it.stamp})
		}
	}
	stats.Due = len(due)
	for i, d := range due {
		if i >= e.maxDocs {
			stats.Deferred = len(due) - i
			break
		}
		written, err := e.fetchCSAF(ctx, src, d.link, false, e.listingFor(src.Corpus))
		stats.Fetched++
		if e.checkpoint != nil && stats.Fetched%checkpointEvery == 0 {
			e.checkpoint(src.ID, *st)
		}
		switch {
		case err == nil:
			if written {
				stats.Written++
			} else {
				stats.Skipped++
			}
			st.Seen[d.key] = d.stamp
		case errUnreachable(err):
			stats.Deferred = len(due) - i
			return stats, err
		default:
			stats.Failed++
			st.Seen[d.key] = d.stamp
		}
	}
	return stats, nil
}

// ── Cisco publication listing (enrich) ───────────────────────────────────────

// runListing reads the publication listing page by page (the source URL's
// offset/limit parameters), indexes it, and re-applies it to every stored
// advisory of the corpus source it enriches. A failure keeps the previous
// index; Merge already guarantees a skipped listing never downgrades.
func (e *pollEnv) runListing(ctx context.Context, src Source, st *SourceState) (RunStats, error) {
	var stats RunStats
	first, err := url.Parse(src.URL)
	if err != nil {
		return stats, &FetchError{Class: ClassRefused, URL: src.URL, Reason: "unparseable source URL"}
	}
	q := first.Query()
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit <= 0 || limit > 1000 {
		limit = 100
	}
	body0, changed, err := e.getIndex(ctx, src, st, src.URL, ExpectJSON, maxListingBytes)
	if err != nil {
		return stats, err
	}
	if !changed && e.listingFor(src.Enriches) != nil {
		return stats, nil
	}
	if body0 == nil {
		resp, err := e.f.Get(ctx, Request{URL: src.URL, Prefixes: src.Prefixes, MaxBytes: maxListingBytes, Expect: ExpectJSON})
		if err != nil {
			return stats, err
		}
		body0 = resp.Body
	}
	var all []ciscolisting.Publication
	body := body0
	for page := 0; page < maxListingPages; page++ {
		if page > 0 {
			q.Set("offset", strconv.Itoa(page*limit))
			next := *first
			next.RawQuery = q.Encode()
			resp, err := e.f.Get(ctx, Request{URL: next.String(), Prefixes: src.Prefixes, MaxBytes: maxListingBytes, Expect: ExpectJSON})
			if err != nil {
				return stats, err
			}
			body = resp.Body
		}
		pubs, err := ciscolisting.Parse(body)
		if err != nil {
			return stats, &FetchError{Class: ClassInvalid, URL: src.URL, Reason: err.Error()}
		}
		all = append(all, pubs...)
		if len(pubs) < limit {
			break
		}
	}
	stats.Listed = len(all)
	idx := ciscolisting.Index(all)
	e.mu.Lock()
	if e.listing == nil {
		e.listing = map[string]map[string]ciscolisting.Publication{}
	}
	e.listing[src.Enriches] = idx
	e.mu.Unlock()
	advs, err := e.store.List(ctx, src.Enriches)
	if err != nil {
		return stats, storageErr(err)
	}
	for _, a := range advs {
		before := a
		if !corpus.ApplyCiscoListing(&a, idx) {
			continue
		}
		same, err := materiallyEqual(before, a)
		if err != nil {
			return stats, storageErr(err)
		}
		if same {
			continue
		}
		if err := e.store.Put(ctx, a); err != nil {
			return stats, storageErr(err)
		}
		stats.Written++
	}
	return stats, nil
}

// ── CISA KEV ─────────────────────────────────────────────────────────────────

// LoadStoredKEV primes the in-memory catalog from the state directory.
func (e *pollEnv) LoadStoredKEV(st *StateStore) error {
	raw, err := st.LoadKEV()
	if err != nil || raw == nil {
		return err
	}
	cat, err := kev.Parse(raw)
	if err != nil {
		return fmt.Errorf("advsync: stored kev: %w", err)
	}
	e.mu.Lock()
	e.kev = cat
	e.mu.Unlock()
	return nil
}

// runKEV refreshes the KEV catalog and, when its catalogVersion changed,
// re-joins it into every stored advisory.
func (e *pollEnv) runKEV(ctx context.Context, src Source, st *SourceState, state *StateStore) (RunStats, error) {
	var stats RunStats
	body, _, err := e.getIndex(ctx, src, st, src.URL, ExpectJSON, 32<<20)
	if err != nil {
		return stats, err
	}
	if body == nil {
		if e.kevCatalog() != nil {
			return stats, nil
		}
		resp, err := e.f.Get(ctx, Request{URL: src.URL, Prefixes: src.Prefixes, MaxBytes: 32 << 20, Expect: ExpectJSON})
		if err != nil {
			return stats, err
		}
		body = resp.Body
	}
	cat, err := kev.Parse(body)
	if err != nil {
		return stats, &FetchError{Class: ClassInvalid, URL: src.URL, Reason: err.Error()}
	}
	stats.Listed = len(cat.Entries)
	if err := state.SaveKEV(body); err != nil {
		return stats, storageErr(err)
	}
	e.mu.Lock()
	e.kev = cat
	e.mu.Unlock()
	if cat.CatalogVersion == st.Cursor {
		return stats, nil
	}
	n, err := e.rejoinKEV(ctx, cat)
	stats.Written = n
	if err != nil {
		return stats, err
	}
	st.Cursor = cat.CatalogVersion
	return stats, nil
}

func (e *pollEnv) rejoinKEV(ctx context.Context, cat *kev.Catalog) (int, error) {
	written := 0
	for _, source := range corpusSourceIDs() {
		advs, err := e.store.List(ctx, source)
		if err != nil {
			return written, storageErr(err)
		}
		for _, a := range advs {
			before := a
			corpus.ApplyKEV(&a, cat)
			same, err := materiallyEqual(before, a)
			if err != nil {
				return written, storageErr(err)
			}
			if same {
				continue
			}
			if err := e.store.Put(ctx, a); err != nil {
				return written, storageErr(err)
			}
			written++
		}
	}
	return written, nil
}

// ── CVE JSON 5 delta ─────────────────────────────────────────────────────────

type cveDelta struct {
	FetchTime string          `json:"fetchTime"`
	New       []cveDeltaEntry `json:"new"`
	Updated   []cveDeltaEntry `json:"updated"`
}

type cveDeltaEntry struct {
	CVEID       string `json:"cveId"`
	GithubLink  string `json:"githubLink"`
	DateUpdated string `json:"dateUpdated"`
}

// selects reports whether rec belongs to one of the selectors.
func selects(sel []CVE5Selector, rec *cverecord.Record) bool {
	for _, s := range sel {
		if len(s.Assigners) > 0 && !containsFold(s.Assigners, rec.Assigner) {
			continue
		}
		if len(s.Vendors) == 0 && len(s.Products) == 0 {
			return true
		}
		for _, a := range rec.CNA.Affected {
			if (len(s.Vendors) == 0 || containsFold(s.Vendors, a.Vendor)) &&
				(len(s.Products) == 0 || containsFold(s.Products, a.Product)) {
				return true
			}
		}
	}
	return false
}

func containsFold(list []string, v string) bool {
	v = strings.TrimSpace(v)
	for _, s := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

// runCVE5 reads the CVE program's delta file (the most recent publication
// run's new/updated records) and stores the records of profiled vendors.
// Coverage is forward-only from the first sync: the delta holds one run's
// changes, so a gap between polls longer than a run is recorded on the
// status, never hidden. A REJECTED record is removed from the corpus.
func (e *pollEnv) runCVE5(ctx context.Context, src Source, st *SourceState) (RunStats, error) {
	var stats RunStats
	if len(src.CVE5) == 0 {
		return stats, nil
	}
	prevSuccess := st.LastSuccess
	body, _, err := e.getIndex(ctx, src, st, src.URL, ExpectJSON, 4<<20)
	if err != nil {
		return stats, err
	}
	if body == nil {
		return stats, nil
	}
	var d cveDelta
	if err := jsonguard.Decode(body, 4<<20, 8, &d); err != nil {
		return stats, &FetchError{Class: ClassInvalid, URL: src.URL, Reason: err.Error()}
	}
	entries := append(append([]cveDeltaEntry(nil), d.New...), d.Updated...)
	if len(entries) > maxCVEDelta {
		return stats, &FetchError{Class: ClassInvalid, URL: src.URL, Reason: "delta: too many entries"}
	}
	if ft, err := time.Parse(time.RFC3339, d.FetchTime); err == nil && !prevSuccess.IsZero() && ft.Sub(prevSuccess) > 30*time.Minute {
		st.Gap = fmt.Sprintf("the CVE change feed was not read between %s and %s; records changed in between may be missing",
			prevSuccess.UTC().Format(time.RFC3339), ft.UTC().Format(time.RFC3339))
	}
	st.Cursor = d.FetchTime
	stats.Listed = len(entries)
	if st.Seen == nil {
		st.Seen = map[string]string{}
	}
	for _, en := range entries {
		id := kev.NormalizeCVE(en.CVEID)
		if id == "" || st.Seen[id] == en.DateUpdated {
			continue
		}
		stats.Due++
		if stats.Fetched >= e.maxDocs {
			stats.Deferred++
			continue
		}
		resp, err := e.f.Get(ctx, Request{URL: en.GithubLink, Prefixes: src.Prefixes, MaxBytes: 4 << 20, Expect: ExpectJSON})
		stats.Fetched++
		if err != nil {
			if errUnreachable(err) {
				return stats, err
			}
			stats.Failed++
			st.Seen[id] = en.DateUpdated
			continue
		}
		rec, err := cverecord.Parse(resp.Body)
		if err != nil || !strings.EqualFold(rec.ID, id) {
			stats.Failed++
			st.Seen[id] = en.DateUpdated
			continue
		}
		st.Seen[id] = en.DateUpdated
		if !selects(src.CVE5, rec) {
			stats.Skipped++
			continue
		}
		if strings.EqualFold(rec.State, "REJECTED") {
			if err := e.store.Delete(ctx, src.Corpus, rec.ID); err != nil {
				return stats, storageErr(err)
			}
			stats.Written++
			continue
		}
		adv, err := corpus.FromCVERecord(rec, corpus.SourceMeta{Source: src.Corpus})
		if err != nil {
			stats.Failed++
			continue
		}
		corpus.ApplyKEV(&adv, e.kevCatalog())
		written, err := writeIfChanged(ctx, e.store, adv)
		if err != nil {
			if errUnreachable(err) {
				return stats, err
			}
			stats.Failed++
			continue
		}
		if written {
			stats.Written++
		} else {
			stats.Skipped++
		}
	}
	return stats, nil
}
