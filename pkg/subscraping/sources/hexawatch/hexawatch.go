// Package hexawatch logic
package hexawatch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	jsoniter "github.com/json-iterator/go"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// Hexawatch (https://hexawatch.eu) serves the hostnames of the public
// Certificate Transparency logs over a JSON API. It works without a key, at
// one request every 5 seconds per IP; a key raises the rate, the page size
// and the pagination depth. Each response states the caller's spacing in
// X-Hexawatch-Min-Interval-Ms, and next_cursor is empty where the plan stops,
// so the source needs no plan numbers of its own.

const (
	searchURL = "https://api.hexawatch.eu/api/search"
	signupURL = "https://app.hexawatch.eu/signup?ref=subfinder"
	// pageLimit asks for the largest page; the API clamps it to the plan.
	pageLimit = 10000
	// keylessInterval spaces keyless requests from the start. A keyed
	// caller sends freely until the API announces its plan's spacing; the
	// requests it refuses meanwhile come back with a Retry-After.
	keylessInterval = 5 * time.Second
	// maxWait bounds how long a domain waits for its turn. Past it the
	// domain skips this source rather than hold up the rest of the run.
	// subfinder enumerates -t domains at once (10 by default), so a default
	// keyless run queues at most 10 × 5.25 s and never skips.
	maxWait = time.Minute
)

// notify prints a line for the user. A variable so tests can read it.
var notify = func(msg string) { gologger.Info().Msg(msg) }

type searchResponse struct {
	Hits []struct {
		SAN     string   `json:"san"`
		AllSANs []string `json:"all_sans"`
	} `json:"hits"`
	NextCursor  string `json:"next_cursor"`
	UpgradeHint *struct {
		Message   string `json:"message"`
		SignupURL string `json:"signup_url"`
	} `json:"upgrade_hint"`
}

// state is shared by every Source of the process: subfinder builds a new
// Source for each domain and enumerates several domains at once, while the
// API's spacing, a spent quota and the single notice hold for the whole run.
type state struct {
	mu       sync.Mutex
	accounts map[string]*account
	noticed  bool
}

// account is what the API enforces for one set of keys (or none).
type account struct {
	last         time.Time     // slot of the latest request
	notBefore    time.Time     // set by a rate limit's Retry-After
	interval     time.Duration // spacing between requests
	stoppedUntil time.Time     // spent monthly quota: no requests until then
	refused      bool          // the API refused the key: no requests this run
}

func newState() *state { return &state{accounts: map[string]*account{}} }

var shared = newState()

// account returns the account for these keys, creating it on first use.
func (st *state) account(keys []string) *account {
	st.mu.Lock()
	defer st.mu.Unlock()
	id := strings.Join(keys, "\n")
	a, ok := st.accounts[id]
	if !ok {
		a = &account{}
		if len(keys) == 0 {
			a.interval = keylessInterval
		}
		st.accounts[id] = a
	}
	return a
}

// wait takes the account's next request slot and sleeps until it. It
// returns false when the request should not go: the account is stopped
// (also by another domain's answer during the sleep), the slot is more than
// maxWait away, or ctx ended.
func (a *account) wait(ctx context.Context) bool {
	d, ok := a.turn()
	if !ok || !sleep(ctx, d) {
		return false
	}
	shared.mu.Lock()
	defer shared.mu.Unlock()
	return !a.stopped(time.Now())
}

// turn reserves the next request slot and returns how long until it.
// Slots are one interval apart, plus 5 % so that network jitter never lands
// a request early in the API's one-request bucket. They are computed from
// the current interval, so a newly announced one applies at once.
func (a *account) turn() (time.Duration, bool) {
	shared.mu.Lock()
	defer shared.mu.Unlock()
	now := time.Now()
	slot := latest(now, a.notBefore)
	if !a.last.IsZero() {
		slot = latest(slot, a.last.Add(a.interval+a.interval/20))
	}
	if a.stopped(now) || slot.Sub(now) > maxWait {
		return 0, false
	}
	a.last = slot
	return slot.Sub(now), true
}

// stopped reports whether the account may not send; shared.mu is held.
func (a *account) stopped(now time.Time) bool {
	return a.refused || now.Before(a.stoppedUntil)
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// apply records an announced interval (negative: none) and f's change to
// the account in one locked update.
func (a *account) apply(interval time.Duration, f func(*account)) {
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if interval >= 0 {
		a.interval = interval
	}
	if f != nil {
		f(a)
	}
}

// noticeOnce prints msg unless the run has already printed its one line.
func noticeOnce(msg string) {
	shared.mu.Lock()
	first := !shared.noticed
	shared.noticed = true
	shared.mu.Unlock()
	if first {
		notify(msg)
	}
}

// Source is the passive scraping agent
type Source struct {
	mu      sync.Mutex
	stats   subscraping.Statistics
	apiKeys []string
}

// Run function returns all subdomains found with the service
func (s *Source) Run(ctx context.Context, domain string, session *subscraping.Session) <-chan subscraping.Result {
	results := make(chan subscraping.Result)
	s.mu.Lock()
	apiKeys := s.apiKeys
	s.mu.Unlock()

	go func() {
		var stats subscraping.Statistics
		defer func(startTime time.Time) {
			stats.TimeTaken = time.Since(startTime)
			s.mu.Lock()
			s.stats = stats
			s.mu.Unlock()
			close(results)
		}(time.Now())

		acct := shared.account(apiKeys)
		keys := subscraping.NewKeyRing(apiKeys)
		hint := ""
		cursor := ""
		for {
			page := s.fetch(ctx, session, keys, acct, domain, cursor, &stats, results)
			if page == nil {
				stats.Skipped = stats.Requests == 0
				return
			}
			if page.UpgradeHint != nil && hint == "" {
				hint = fmt.Sprintf("Hexawatch: %s %s", page.UpgradeHint.Message, page.UpgradeHint.SignupURL)
			}
			for _, hit := range page.Hits {
				for _, name := range append([]string{hit.SAN}, hit.AllSANs...) {
					for _, sub := range session.Extractor.Extract(name) {
						select {
						case <-ctx.Done():
							return
						case results <- subscraping.Result{Source: s.Name(), Type: subscraping.Subdomain, Value: sub}:
							stats.Results++
						}
						if session.MaxResults > 0 && stats.Results >= session.MaxResults {
							return
						}
					}
				}
			}
			if page.NextCursor == "" {
				break
			}
			cursor = page.NextCursor
		}

		// One line per run, after the results: the API's hint when it gave
		// one, otherwise, without a key, what a key would change.
		switch {
		case hint != "":
			noticeOnce(hint)
		case keys.Empty():
			noticeOnce(fmt.Sprintf("Hexawatch: used without a key, at one request every %s. A free key (no card) or a paid plan goes faster and deeper: %s", keylessInterval, signupURL))
		}
	}()

	return results
}

// fetch gets one page. It returns nil when this domain should stop.
func (s *Source) fetch(ctx context.Context, session *subscraping.Session, keys *subscraping.KeyRing[string], acct *account, domain, cursor string, stats *subscraping.Statistics, results chan<- subscraping.Result) *searchResponse {
	q := url.Values{"q": {"*." + domain}, "limit": {strconv.Itoa(pageLimit)}, "client": {"subfinder"}}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	// A rate-limited page is tried once more, in the first slot after the
	// API's Retry-After.
	for range 2 {
		if !acct.wait(ctx) {
			gologger.Debug().Msgf("hexawatch: no request slot for %s within %s, or the run stopped", domain, maxWait)
			return nil
		}
		resp, err := keys.Do(session, func(key string) (*http.Response, error) {
			stats.Requests++
			return session.Get(ctx, searchURL+"?"+q.Encode(), "", headers(key))
		})
		page, retry := s.read(acct, domain, resp, err, stats, results)
		session.DiscardHTTPResponse(resp)
		if !retry {
			return page
		}
	}
	return nil
}

// read handles one response; retry reports a rate limit worth one more try.
// Each path records what the response says about the account (its spacing,
// a stop) in a single apply, so a domain taking its turn meanwhile never
// sees half of it.
func (s *Source) read(acct *account, domain string, resp *http.Response, err error, stats *subscraping.Statistics, results chan<- subscraping.Result) (*searchResponse, bool) {
	status, interval, retryIn := 0, time.Duration(-1), time.Duration(-1)
	if resp != nil {
		status, retryIn = resp.StatusCode, retryAfter(resp.Header)
		// A reply without the header (a proxy's error page) keeps the spacing.
		if ms, convErr := strconv.Atoi(resp.Header.Get("X-Hexawatch-Min-Interval-Ms")); convErr == nil && ms >= 0 {
			interval = time.Duration(ms) * time.Millisecond
		}
	}

	switch status {
	case http.StatusTooManyRequests:
		var why struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = jsoniter.NewDecoder(resp.Body).Decode(&why)
		if why.Error == "quota_exceeded" {
			// Retry-After is the time to the quota's renewal (at most a day),
			// so a long-lived program that embeds subfinder resumes then.
			if retryIn <= 0 || retryIn > 24*time.Hour {
				retryIn = 24 * time.Hour
			}
			acct.apply(interval, func(a *account) { a.stoppedUntil = time.Now().Add(retryIn) })
			noticeOnce("Hexawatch: " + why.Message + " " + signupURL)
			return nil, false
		}
		// Without Retry-After the 429 is not the API's: nothing to wait for.
		acct.apply(interval, func(a *account) {
			if retryIn >= 0 {
				a.notBefore = latest(a.notBefore, time.Now().Add(retryIn))
			}
		})
		gologger.Debug().Msgf("hexawatch: rate limited on %s", domain)
		return nil, retryIn >= 0
	case http.StatusUnauthorized, http.StatusForbidden:
		first := false
		acct.apply(interval, func(a *account) { first, a.refused = !a.refused, true })
		if first {
			s.fail(results, stats, fmt.Errorf("the Hexawatch API key was refused (%d); check it, or remove it to run without a key", status))
		}
		return nil, false
	}

	acct.apply(interval, nil)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			s.fail(results, stats, err)
		}
		return nil, false
	}
	page := &searchResponse{}
	if jsoniter.NewDecoder(resp.Body).Decode(page) != nil {
		s.fail(results, stats, fmt.Errorf("hexawatch sent a reply that is not JSON (status %d)", status))
		return nil, false
	}
	return page, false
}

func (s *Source) fail(results chan<- subscraping.Result, stats *subscraping.Statistics, err error) {
	results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
	stats.Errors++
}

// retryAfter reads Retry-After in seconds; -1 when there is none.
func retryAfter(h http.Header) time.Duration {
	secs, err := strconv.Atoi(h.Get("Retry-After"))
	if err != nil || secs < 0 {
		return -1
	}
	return time.Duration(secs) * time.Second
}

func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func headers(key string) map[string]string {
	h := map[string]string{"Accept": "application/json"}
	if key != "" {
		h["Authorization"] = "Bearer " + key
	}
	return h
}

// Name returns the name of the source
func (s *Source) Name() string {
	return "hexawatch"
}

func (s *Source) IsDefault() bool {
	return true
}

func (s *Source) HasRecursiveSupport() bool {
	return false
}

func (s *Source) KeyRequirement() subscraping.KeyRequirement {
	return subscraping.OptionalKey
}

func (s *Source) NeedsKey() bool {
	return s.KeyRequirement() == subscraping.RequiredKey
}

func (s *Source) AddApiKeys(keys []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apiKeys = slices.Clone(keys)
}

// Statistics returns a snapshot of the most recently completed run.
func (s *Source) Statistics() subscraping.Statistics {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}
