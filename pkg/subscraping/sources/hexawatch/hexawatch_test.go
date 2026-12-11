package hexawatch

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type noLimit struct{}

func (noLimit) Wait(ctx context.Context, _ string) error { return ctx.Err() }

// reply is one canned API answer.
type reply struct {
	status   int
	body     string
	interval string // X-Hexawatch-Min-Interval-Ms, sent when not empty
	headers  map[string]string
}

func page(body string) reply { return reply{status: http.StatusOK, body: body, interval: "0"} }

// fake serves the replies in order and records each request and when it came.
type fake struct {
	mu       sync.Mutex
	replies  []reply
	requests []*http.Request
	at       []time.Time
}

func (f *fake) roundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, req)
	f.at = append(f.at, time.Now())
	r := reply{status: http.StatusInternalServerError, body: "no more replies"}
	if len(f.replies) > 0 {
		r, f.replies = f.replies[0], f.replies[1:]
	}
	h := http.Header{}
	if r.interval != "" {
		h.Set("X-Hexawatch-Min-Interval-Ms", r.interval)
	}
	for k, v := range r.headers {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: r.status, Body: io.NopCloser(strings.NewReader(r.body)), Header: h, Request: req}, nil
}

func (f *fake) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

// run is one subfinder run: it starts from fresh shared state and, like
// subfinder, builds a new Source for every domain.
type run struct {
	t     *testing.T
	keys  []string
	fake  *fake
	mu    sync.Mutex
	notes []string
}

func newRun(t *testing.T, keys []string, replies ...reply) *run {
	r := &run{t: t, keys: keys, fake: &fake{replies: replies}}
	prevNotify, prevShared := notify, shared
	shared = newState()
	notify = func(msg string) {
		r.mu.Lock()
		r.notes = append(r.notes, msg)
		r.mu.Unlock()
	}
	t.Cleanup(func() { notify, shared = prevNotify, prevShared })
	return r
}

type outcome struct {
	names []string
	errs  []error
	stats subscraping.Statistics
}

func (r *run) domainCtx(ctx context.Context, domain string, maxResults int) outcome {
	r.t.Helper()
	source := &Source{}
	if len(r.keys) > 0 {
		source.AddApiKeys(r.keys)
	}
	extractor, err := subscraping.NewSubdomainExtractor(domain)
	require.NoError(r.t, err)
	session := &subscraping.Session{
		Client:         &http.Client{Transport: roundTripFunc(r.fake.roundTrip)},
		RequestLimiter: noLimit{},
		Extractor:      extractor,
		MaxResults:     maxResults,
	}
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, source.Name())
	var o outcome
	for res := range source.Run(ctx, domain, session) {
		switch res.Type {
		case subscraping.Subdomain:
			o.names = append(o.names, res.Value)
		case subscraping.Error:
			o.errs = append(o.errs, res.Error)
		}
	}
	o.stats = source.Statistics()
	return o
}

func (r *run) domain(domain string) outcome {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return r.domainCtx(ctx, domain, 0)
}

// domains enumerates several domains at once, as subfinder does with -t.
func (r *run) domains(domains ...string) []outcome {
	out := make([]outcome, len(domains))
	var wg sync.WaitGroup
	for i, d := range domains {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = r.domain(d)
		}()
	}
	wg.Wait()
	return out
}

func (r *run) notices() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.notes...)
}

func TestKeylessQuery(t *testing.T) {
	r := newRun(t, nil, reply{status: http.StatusOK, interval: "5000",
		body: `{"hits":[{"san":"a.example.com","all_sans":["b.example.com","other.org"]}],"next_cursor":""}`})
	o := r.domain("example.com")
	require.Empty(t, o.errs)
	require.ElementsMatch(t, []string{"a.example.com", "b.example.com"}, o.names)
	require.Equal(t, 1, r.fake.count())
	req := r.fake.requests[0]
	require.Equal(t, "https://api.hexawatch.eu/api/search", req.URL.Scheme+"://"+req.URL.Host+req.URL.Path)
	require.Equal(t, "*.example.com", req.URL.Query().Get("q"))
	require.Equal(t, "10000", req.URL.Query().Get("limit"))
	require.Equal(t, "subfinder", req.URL.Query().Get("client"))
	require.Empty(t, req.Header.Get("Authorization"))
}

func TestKeyedFollowsTheCursor(t *testing.T) {
	r := newRun(t, []string{"crt_live_test"},
		page(`{"hits":[{"san":"a.example.com"}],"next_cursor":"c2"}`),
		page(`{"hits":[{"san":"b.example.com"}],"next_cursor":""}`))
	o := r.domain("example.com")
	require.Empty(t, o.errs)
	require.ElementsMatch(t, []string{"a.example.com", "b.example.com"}, o.names)
	require.Equal(t, 2, r.fake.count())
	require.Equal(t, "Bearer crt_live_test", r.fake.requests[0].Header.Get("Authorization"))
	require.Empty(t, r.fake.requests[0].URL.Query().Get("cursor"))
	require.Equal(t, "c2", r.fake.requests[1].URL.Query().Get("cursor"))
	require.Empty(t, r.notices(), "a keyed run that got everything says nothing")
}

func TestMaxResultsStopsPaging(t *testing.T) {
	r := newRun(t, []string{"k"},
		page(`{"hits":[{"san":"a.example.com"},{"san":"b.example.com"}],"next_cursor":"c2"}`),
		page(`{"hits":[{"san":"c.example.com"}],"next_cursor":""}`))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	o := r.domainCtx(ctx, "example.com", 2)
	require.Len(t, o.names, 2)
	require.Equal(t, 1, r.fake.count())
}

func TestEmptyResult(t *testing.T) {
	keyless := newRun(t, nil, reply{status: http.StatusOK, interval: "0", body: `{"hits":[],"next_cursor":""}`})
	o := keyless.domain("example.com")
	require.Empty(t, o.names)
	require.Empty(t, o.errs)
	require.Len(t, keyless.notices(), 1, "keyless: only the one line about the key")

	keyed := newRun(t, []string{"k"}, page(`{"hits":[],"next_cursor":""}`))
	o = keyed.domain("example.com")
	require.Empty(t, o.names)
	require.Empty(t, o.errs)
	require.Empty(t, keyed.notices())
}

func TestOneNoticePerRun(t *testing.T) {
	r := newRun(t, nil,
		reply{status: http.StatusOK, interval: "0", body: `{"hits":[{"san":"a.example.com"}],"next_cursor":""}`},
		reply{status: http.StatusOK, interval: "0", body: `{"hits":[{"san":"a.example.org"}],"next_cursor":""}`})
	r.domain("example.com")
	r.domain("example.org")
	notes := r.notices()
	require.Len(t, notes, 1)
	require.Contains(t, notes[0], "without a key")
	require.Contains(t, notes[0], "https://app.hexawatch.eu/signup?ref=subfinder")
}

func TestTheAPIHintIsTheNotice(t *testing.T) {
	r := newRun(t, nil, reply{status: http.StatusOK, interval: "0", body: `{"hits":[{"san":"a.example.com"}],"next_cursor":"",
		"upgrade_hint":{"reason":"truncated","message":"Showing the first 1,000 names.","signup_url":"https://app.hexawatch.eu/signup?ref=subfinder"}}`})
	r.domain("example.com")
	require.Equal(t, []string{"Hexawatch: Showing the first 1,000 names. https://app.hexawatch.eu/signup?ref=subfinder"}, r.notices())
}

// Domains enumerated at once share one spacing, with a 5 % margin: the
// API's bucket holds one request.
func TestConcurrentDomainsAreSpaced(t *testing.T) {
	var replies []reply
	for range 3 {
		replies = append(replies, reply{status: http.StatusOK, interval: "200", body: `{"hits":[],"next_cursor":""}`})
	}
	r := newRun(t, []string{"k"}, replies...)
	shared.account([]string{"k"}).interval = 200 * time.Millisecond // as announced by an earlier answer
	r.domains("a.com", "b.com", "c.com")
	require.Equal(t, 3, r.fake.count())
	for i := 1; i < 3; i++ {
		require.GreaterOrEqual(t, r.fake.at[i].Sub(r.fake.at[i-1]), 200*time.Millisecond)
	}
}

// Without a key the first requests are spaced before any answer arrives.
func TestKeylessSpacingBeforeTheFirstAnswer(t *testing.T) {
	newRun(t, nil)
	a := shared.account(nil)
	first, ok := a.turn()
	require.True(t, ok)
	require.Zero(t, first)
	second, ok := a.turn()
	require.True(t, ok)
	require.GreaterOrEqual(t, second, 5*time.Second+200*time.Millisecond)
}

// subfinder's default -t 10 keyless queues at most 10 × 5.25 s: no domain
// of a default run skips the source.
func TestDefaultThreadsNeverSkip(t *testing.T) {
	require.Greater(t, maxWait, 10*(keylessInterval+keylessInterval/20))
}

// A domain that would wait longer than maxWait for its turn skips the
// source instead of holding up subfinder's run.
func TestALongWaitSkipsTheDomain(t *testing.T) {
	r := newRun(t, nil, reply{status: http.StatusOK, interval: "70000", body: `{"hits":[{"san":"a.example.com"}],"next_cursor":""}`})
	require.Len(t, r.domain("example.com").names, 1)
	start := time.Now()
	o := r.domain("example.org")
	require.Less(t, time.Since(start), time.Second)
	require.Empty(t, o.errs)
	require.True(t, o.stats.Skipped)
	require.Equal(t, 1, r.fake.count())
}

func TestCancelWhileWaiting(t *testing.T) {
	r := newRun(t, nil, reply{status: http.StatusOK, interval: "20000", body: `{"hits":[],"next_cursor":""}`})
	r.domain("example.com")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	r.domainCtx(ctx, "example.org", 0)
	require.Less(t, time.Since(start), time.Second)
	require.Equal(t, 1, r.fake.count())
}

// A reply without the interval header (a proxy's 502) keeps the spacing
// the API announced.
func TestHeaderlessReplyKeepsTheSpacing(t *testing.T) {
	r := newRun(t, []string{"k"},
		reply{status: http.StatusOK, interval: "300", body: `{"hits":[],"next_cursor":""}`},
		reply{status: http.StatusBadGateway, body: "<html>bad gateway</html>"})
	r.domain("example.com")
	r.domain("example.org")
	require.Equal(t, 300*time.Millisecond, shared.account([]string{"k"}).interval)
}

func TestSpentQuotaStopsTheRun(t *testing.T) {
	r := newRun(t, []string{"k"}, reply{status: http.StatusTooManyRequests, interval: "0",
		headers: map[string]string{"Retry-After": "3600"},
		body:    `{"error":"quota_exceeded","message":"Monthly quota reached."}`})
	first := r.domain("a.com")
	require.Empty(t, first.errs, "a spent quota is a limit, not an error")
	for _, o := range r.domains("b.com", "c.com") {
		require.Empty(t, o.errs)
		require.True(t, o.stats.Skipped)
	}
	require.Equal(t, 1, r.fake.count())
	require.Equal(t, []string{"Hexawatch: Monthly quota reached. https://app.hexawatch.eu/signup?ref=subfinder"}, r.notices())

	// The stop lasts as long as the API's Retry-After, so a long-lived
	// program that embeds subfinder resumes when the quota renews.
	a := shared.account([]string{"k"})
	require.WithinDuration(t, time.Now().Add(time.Hour), a.stoppedUntil, 5*time.Second)
	a.stoppedUntil = time.Now().Add(-time.Second)
	r.domain("d.com")
	require.Equal(t, 2, r.fake.count())
}

// Before the API has announced a keyed caller's spacing, domains started
// together may outrun it: the ones refused with Retry-After take the next
// slots and are answered.
func TestKeyedBurstBeforeTheFirstAnswer(t *testing.T) {
	limited := reply{status: http.StatusTooManyRequests, interval: "100",
		headers: map[string]string{"Retry-After": "1"}, body: `{"error":"rate_limited","message":"Slow down."}`}
	ok := reply{status: http.StatusOK, interval: "100", body: `{"hits":[{"san":"www.a.com"},{"san":"www.b.com"},{"san":"www.c.com"}],"next_cursor":""}`}
	r := newRun(t, []string{"k"}, ok, limited, limited, ok, ok)
	outs := r.domains("a.com", "b.com", "c.com")
	found := 0
	for _, o := range outs {
		require.Empty(t, o.errs)
		found += len(o.names)
	}
	require.Equal(t, 3, found, "every domain got its answer")
	require.Equal(t, 5, r.fake.count(), "one retry per refused domain")
}

func TestQuotaStopIsPerKey(t *testing.T) {
	r := newRun(t, []string{"spent"}, reply{status: http.StatusTooManyRequests, interval: "0",
		headers: map[string]string{"Retry-After": "3600"}, body: `{"error":"quota_exceeded","message":"Monthly quota reached."}`},
		page(`{"hits":[{"san":"a.example.org"}],"next_cursor":""}`))
	r.domain("example.com")
	r.keys = []string{"other"}
	require.Len(t, r.domain("example.org").names, 1)
}

func TestRefusedKeyStopsTheRunWithOneError(t *testing.T) {
	refused := reply{status: http.StatusUnauthorized, body: `{"error":"invalid api key"}`}
	r := newRun(t, []string{"revoked"}, refused, refused)
	first := r.domain("example.com")
	second := r.domain("example.org")
	require.Len(t, first.errs, 1)
	require.Contains(t, first.errs[0].Error(), "API key was refused")
	require.Empty(t, second.errs)
	require.Equal(t, 1, r.fake.count())
}

// A rate limit ends the domain, keeps its names, and pushes the next
// request past Retry-After.
func TestRateLimitedTwiceKeepsWhatItHas(t *testing.T) {
	limited := reply{status: http.StatusTooManyRequests, interval: "0", headers: map[string]string{"Retry-After": "1"},
		body: `{"error":"rate_limited","message":"Slow down."}`}
	r := newRun(t, []string{"k"}, page(`{"hits":[{"san":"a.example.com"}],"next_cursor":"c2"}`), limited, limited)
	start := time.Now()
	o := r.domain("example.com")
	require.Equal(t, []string{"a.example.com"}, o.names)
	require.Empty(t, o.errs)
	require.Equal(t, 3, r.fake.count(), "one retry, after Retry-After")
	require.GreaterOrEqual(t, r.fake.at[2].Sub(r.fake.at[1]), time.Second)
	require.Less(t, time.Since(start), 3*time.Second)
	require.Empty(t, r.notices())
}

// A 429 without Retry-After is not the API's: nothing to wait for.
func TestRateLimitedWithoutRetryAfterStops(t *testing.T) {
	r := newRun(t, []string{"k"}, reply{status: http.StatusTooManyRequests, body: `{"error":"denied"}`})
	o := r.domain("example.com")
	require.Empty(t, o.errs)
	require.Equal(t, 1, r.fake.count())
}

func TestNonJSONReplies(t *testing.T) {
	r := newRun(t, []string{"k"},
		reply{status: http.StatusOK, body: "<html>maintenance</html>"},
		reply{status: http.StatusBadGateway, body: "<html>bad gateway</html>"})
	o := r.domain("example.com")
	require.Len(t, o.errs, 1)
	require.Contains(t, o.errs[0].Error(), "not JSON")
	o = r.domain("example.org")
	require.Len(t, o.errs, 1)
	require.Empty(t, o.names)
}
