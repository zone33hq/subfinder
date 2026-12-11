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
	"sync"
	"time"

	jsoniter "github.com/json-iterator/go"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// Hexawatch (https://hexawatch.eu) indexes the public Certificate
// Transparency logs and serves them over a JSON API. It works without a key
// at one request every 5 seconds per IP; a key raises the rate, the page
// size and the pagination depth. The API sends each caller's limits in
// response headers, so this source paces itself from them instead of
// hard-coding plan numbers.

// baseURL is a variable only so tests can point the source at a fake.
var baseURL = "https://api.hexawatch.eu"

const (
	signupURL = "https://app.hexawatch.eu/signup?ref=subfinder"
	// pageLimit asks for the largest page; the API clamps it to the plan.
	pageLimit = 10000
	// maxRetryWait bounds the single wait on a rate-limit answer.
	maxRetryWait = 30 * time.Second
	// anonymousInterval is the spacing the API enforces without a key,
	// used when an answer does not say.
	anonymousInterval = 5 * time.Second
)

// notify prints a line for the user at info level. A variable so tests can
// read what the source says.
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

type refusal struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// Source is the passive scraping agent
type Source struct {
	mu      sync.Mutex
	stats   subscraping.Statistics
	apiKeys []string
}

// runState is shared by every Source of the process: subfinder builds a
// new Source for each domain of a run, but the API's spacing, a spent
// monthly quota and the single notice line hold for the whole run.
type runState struct {
	pace        sync.Mutex
	nextAllowed time.Time
	interval    time.Duration
	learned     bool // interval came from a response
	// Until the first answer names the plan, one request goes out and the
	// others wait for it on firstDone.
	firstSent       bool
	firstDone       chan struct{}
	quotaSpentUntil time.Time
	keyRefused      bool // the API refused the key (401/403): stop for the run
	noticeOnce      sync.Once
}

var run = &runState{}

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

		run.pace.Lock()
		spent := now().Before(run.quotaSpentUntil) || run.keyRefused
		run.pace.Unlock()
		if spent {
			stats.Skipped = true
			return
		}

		keys := subscraping.NewKeyRing(apiKeys)
		var hint string
		cursor := ""
		for {
			page, stop := s.fetch(ctx, session, keys, domain, cursor, &stats, results)
			if page == nil {
				break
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
			if stop || page.NextCursor == "" {
				break
			}
			cursor = page.NextCursor
		}

		// One line per run, after the results: the API's hint if it gave
		// one, otherwise, without a key, what a key would change.
		switch {
		case hint != "":
			run.noticeOnce.Do(func() { notify(hint) })
		case keys.Empty():
			run.noticeOnce.Do(func() {
				notify(fmt.Sprintf("Hexawatch: used without a key, at one request every %s. A free key (no card) or a paid plan goes faster and deeper: %s", s.intervalText(), signupURL))
			})
		}
	}()

	return results
}

// fetch gets one page, pacing and retrying once on a rate limit. It returns
// nil when the run for this domain should end; stop reports that the page is
// the last one this domain gets.
func (s *Source) fetch(ctx context.Context, session *subscraping.Session, keys *subscraping.KeyRing[string], domain, cursor string, stats *subscraping.Statistics, results chan<- subscraping.Result) (*searchResponse, bool) {
	q := url.Values{"q": {"*." + domain}, "limit": {strconv.Itoa(pageLimit)}, "client": {"subfinder"}}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	reqURL := baseURL + "/api/search?" + q.Encode()

	for attempt := 0; attempt < 2; attempt++ {
		if err := s.waitTurn(ctx); err != nil {
			return nil, true
		}
		resp, err := keys.Do(session, func(key string) (*http.Response, error) {
			stats.Requests++
			return session.Get(ctx, reqURL, "", authHeader(key))
		})
		if resp != nil {
			s.learnInterval(resp.Header, keys.Empty())
		} else {
			s.noAnswer(keys.Empty())
		}
		var statusErr *subscraping.StatusCodeError
		switch {
		case err == nil:
			var page searchResponse
			decErr := jsoniter.NewDecoder(resp.Body).Decode(&page)
			session.DiscardHTTPResponse(resp)
			if decErr != nil {
				s.fail(results, stats, decErr)
				return nil, true
			}
			return &page, false
		case resp != nil && errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusTooManyRequests:
			var why refusal
			_ = jsoniter.NewDecoder(resp.Body).Decode(&why)
			retry, canRetry := retryAfter(resp.Header)
			session.DiscardHTTPResponse(resp)
			if why.Error == "quota_exceeded" {
				run.pace.Lock()
				run.quotaSpentUntil = now().Add(quotaStop(resp.Header))
				run.pace.Unlock()
				run.noticeOnce.Do(func() { notify("Hexawatch: " + why.Message + " " + signupURL) })
				return nil, true
			}
			if attempt == 0 && canRetry {
				gologger.Debug().Msgf("hexawatch: rate limited, retrying in %s", retry)
				if !sleep(ctx, retry) {
					return nil, true
				}
				continue
			}
			gologger.Debug().Msg("hexawatch: still rate limited, keeping what we have")
			return nil, true
		case resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden):
			session.DiscardHTTPResponse(resp)
			run.pace.Lock()
			already := run.keyRefused
			run.keyRefused = true
			run.pace.Unlock()
			if already {
				return nil, true
			}
			s.fail(results, stats, fmt.Errorf("the Hexawatch API key was refused (%d); check it or remove it to run without a key", resp.StatusCode))
			return nil, true
		default:
			session.DiscardHTTPResponse(resp)
			s.fail(results, stats, err)
			return nil, true
		}
	}
	return nil, true
}

func (s *Source) fail(results chan<- subscraping.Result, stats *subscraping.Statistics, err error) {
	results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
	stats.Errors++
}

// waitTurn sleeps until the API's interval since the previous request has
// passed. Requests are spaced across every domain of the run, including
// domains enumerated at the same time.
func (s *Source) waitTurn(ctx context.Context) error {
	run.pace.Lock()
	if !run.learned {
		if !run.firstSent {
			run.firstSent = true
			run.nextAllowed = time.Now()
			run.pace.Unlock()
			return nil
		}
		if run.firstDone == nil {
			run.firstDone = make(chan struct{})
		}
		done := run.firstDone
		run.pace.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
		}
		run.pace.Lock()
	}
	// Reserve the next slot under the lock, so concurrent domains queue
	// one interval apart instead of firing together. The API's bucket
	// holds one request: leave 5 % so network jitter never lands one early.
	slot := time.Now()
	if run.nextAllowed.After(slot) {
		slot = run.nextAllowed
	}
	run.nextAllowed = slot.Add(run.interval + run.interval/20)
	run.pace.Unlock()
	if !sleep(ctx, time.Until(slot)) {
		return ctx.Err()
	}
	run.pace.Lock()
	spent := now().Before(run.quotaSpentUntil) || run.keyRefused
	run.pace.Unlock()
	if spent {
		return errQuotaSpent
	}
	return nil
}

// errQuotaSpent ends a waiting request when the run was stopped meanwhile
// (quota spent or key refused).
var errQuotaSpent = errors.New("hexawatch: stopped for this run")

// learnInterval reads the caller's spacing from the response; without the
// header a keyless caller keeps the anonymous spacing.
func (s *Source) learnInterval(h http.Header, keyless bool) {
	interval := time.Duration(0)
	if keyless {
		interval = anonymousInterval
	}
	ms, err := strconv.Atoi(h.Get("X-Hexawatch-Min-Interval-Ms"))
	announced := err == nil && ms >= 0
	if announced {
		interval = time.Duration(ms) * time.Millisecond
	}
	run.pace.Lock()
	defer run.pace.Unlock()
	if !announced && run.learned {
		// a reply that is not the API's (a proxy's 502): keep what the API said
		return
	}
	if extra := interval - run.interval; extra > 0 {
		run.nextAllowed = run.nextAllowed.Add(extra + extra/20)
	}
	run.interval = interval
	run.answered()
}

// noAnswer releases the requests waiting on the first answer when it never
// came (network error): they fall back to the default spacing.
func (s *Source) noAnswer(keyless bool) {
	run.pace.Lock()
	learned := run.learned
	run.pace.Unlock()
	if !learned {
		s.learnInterval(http.Header{}, keyless)
	}
}

// answered marks the plan's spacing as known; run.pace is held.
func (r *runState) answered() {
	if !r.learned {
		r.learned = true
		if r.firstDone != nil {
			close(r.firstDone)
		}
	}
}

func (s *Source) intervalText() string {
	run.pace.Lock()
	d := run.interval
	run.pace.Unlock()
	if d <= 0 {
		d = anonymousInterval
	}
	if d%time.Second == 0 {
		if d == time.Second {
			return "second"
		}
		return fmt.Sprintf("%d seconds", d/time.Second)
	}
	return fmt.Sprintf("%.1f seconds", d.Seconds())
}

// retryAfter reads the API's Retry-After. Without one (a proxy's 429, not
// the API's) there is nothing to wait for: the source stops instead.
// quotaStop is how long a spent monthly quota stops the source: the API's
// Retry-After (at most a day), so a long-lived program resumes next month.
func quotaStop(h http.Header) time.Duration {
	if secs, err := strconv.Atoi(h.Get("Retry-After")); err == nil && secs > 0 && secs < 86400 {
		return time.Duration(secs) * time.Second
	}
	return 24 * time.Hour
}

// now is the clock for the quota stop; tests move it.
var now = time.Now

func retryAfter(h http.Header) (time.Duration, bool) {
	secs, err := strconv.Atoi(h.Get("Retry-After"))
	if err != nil || secs < 0 {
		return 0, false
	}
	if d := time.Duration(secs) * time.Second; d < maxRetryWait {
		return d, true
	}
	return maxRetryWait, true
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

func authHeader(key string) map[string]string {
	if key == "" {
		return map[string]string{"Accept": "application/json"}
	}
	return map[string]string{"Accept": "application/json", "Authorization": "Bearer " + key}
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
