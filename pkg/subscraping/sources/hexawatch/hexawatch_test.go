package hexawatch

import (
	"context"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type immediateLimiter struct{}

func (immediateLimiter) Wait(ctx context.Context, _ string) error { return ctx.Err() }

// reply is one canned API answer.
type reply struct {
	status  int
	body    string
	headers map[string]string
}

func ok(body string) reply {
	return reply{status: http.StatusOK, body: body, headers: map[string]string{"X-Hexawatch-Min-Interval-Ms": "0"}}
}

// fake serves replies in order and records the requests.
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
	for k, v := range r.headers {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: r.status, Body: io.NopCloser(strings.NewReader(r.body)), Header: h, Request: req}, nil
}

// harness runs a Source against a fake and captures what it tells the user.
type harness struct {
	t      *testing.T
	source *Source
	fake   *fake
	notes  []string
}

func newHarness(t *testing.T, key string, replies ...reply) *harness {
	h := &harness{t: t, source: &Source{}, fake: &fake{replies: replies}}
	if key != "" {
		h.source.AddApiKeys([]string{key})
	}
	prev := notify
	notify = func(msg string) { h.notes = append(h.notes, msg) }
	run = &runState{} // each test is a fresh subfinder run
	t.Cleanup(func() { notify = prev })
	return h
}

func (h *harness) run(domain string) (names []string, errs []error) {
	h.t.Helper()
	session := &subscraping.Session{
		Client:         &http.Client{Transport: roundTripFunc(h.fake.roundTrip)},
		RequestLimiter: immediateLimiter{},
	}
	extractor, err := subscraping.NewSubdomainExtractor(domain)
	require.NoError(h.t, err)
	session.Extractor = extractor
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, h.source.Name())
	for r := range h.source.Run(ctx, domain, session) {
		switch r.Type {
		case subscraping.Subdomain:
			names = append(names, r.Value)
		case subscraping.Error:
			errs = append(errs, r.Error)
		}
	}
	return names, errs
}

const keylessHeaders = "5000"

func anon(body string) reply {
	return reply{status: http.StatusOK, body: body, headers: map[string]string{"X-Hexawatch-Plan": "anonymous", "X-Hexawatch-Min-Interval-Ms": keylessHeaders}}
}

func TestKeylessSinglePage(t *testing.T) {
	h := newHarness(t, "", anon(`{"hits":[{"san":"a.example.com"},{"san":"*.b.example.com"}],"next_cursor":""}`))
	names, errs := h.run("example.com")
	require.Empty(t, errs)
	require.ElementsMatch(t, []string{"a.example.com", "*.b.example.com"}, names) // the runner strips "*." for every source
	require.Len(t, h.fake.requests, 1)
	q := h.fake.requests[0].URL.Query()
	require.Equal(t, "api.hexawatch.eu", h.fake.requests[0].URL.Host)
	require.Equal(t, "*.example.com", q.Get("q"))
	require.Equal(t, "10000", q.Get("limit"))
	require.Equal(t, "subfinder", q.Get("client"))
	require.Empty(t, q.Get("cursor"))
	require.Empty(t, h.fake.requests[0].Header.Get("Authorization"))
}

func TestKeyedFollowsCursorUntilBlank(t *testing.T) {
	h := newHarness(t, "crt_live_test",
		ok(`{"hits":[{"san":"a.example.com"}],"next_cursor":"c1"}`),
		ok(`{"hits":[{"san":"b.example.com"}],"next_cursor":""}`))
	names, errs := h.run("example.com")
	require.Empty(t, errs)
	require.Equal(t, []string{"a.example.com", "b.example.com"}, names)
	require.Len(t, h.fake.requests, 2)
	require.Equal(t, "c1", h.fake.requests[1].URL.Query().Get("cursor"))
	require.Equal(t, "Bearer crt_live_test", h.fake.requests[1].Header.Get("Authorization"))
	require.Empty(t, h.notes, "a keyed run without a hint prints nothing")
}

func TestPacingFollowsTheHeader(t *testing.T) {
	paced := func(body string) reply {
		return reply{status: http.StatusOK, body: body, headers: map[string]string{"X-Hexawatch-Min-Interval-Ms": "120"}}
	}
	h := newHarness(t, "crt_live_test",
		paced(`{"hits":[],"next_cursor":"c1"}`),
		paced(`{"hits":[],"next_cursor":""}`))
	h.run("example.com")
	require.Len(t, h.fake.at, 2)
	require.GreaterOrEqual(t, h.fake.at[1].Sub(h.fake.at[0]), 120*time.Millisecond)
}

func rateLimited() reply {
	return reply{status: http.StatusTooManyRequests, body: `{"error":"rate_limited","message":"slow down","retry_after_seconds":1}`,
		headers: map[string]string{"Retry-After": "0", "X-Hexawatch-Min-Interval-Ms": "0"}}
}

func TestRateLimitedRetriesOnce(t *testing.T) {
	h := newHarness(t, "crt_live_test", rateLimited(), ok(`{"hits":[{"san":"a.example.com"}],"next_cursor":""}`))
	names, errs := h.run("example.com")
	require.Empty(t, errs)
	require.Equal(t, []string{"a.example.com"}, names)
	require.Len(t, h.fake.requests, 2)
}

func TestRateLimitedTwiceStopsAndKeepsResults(t *testing.T) {
	h := newHarness(t, "crt_live_test",
		ok(`{"hits":[{"san":"a.example.com"}],"next_cursor":"c1"}`),
		rateLimited(), rateLimited())
	names, errs := h.run("example.com")
	require.Empty(t, errs, "a rate limit is not an error for the user")
	require.Equal(t, []string{"a.example.com"}, names)
	require.Len(t, h.fake.requests, 3)
}

func TestQuotaExceededStopsForTheRun(t *testing.T) {
	quota := reply{status: http.StatusTooManyRequests,
		body:    `{"error":"quota_exceeded","message":"You've used the 500 anonymous requests allowed per IP this month.","retry_after_seconds":86000}`,
		headers: map[string]string{"Retry-After": "86000"}}
	h := newHarness(t, "", quota)
	names, errs := h.run("example.com")
	require.Empty(t, names)
	require.Empty(t, errs)
	names, errs = h.run("example.org")
	require.Empty(t, names)
	require.Empty(t, errs)
	require.Len(t, h.fake.requests, 1, "no request after the quota is spent")
	require.Len(t, h.notes, 1)
	require.Contains(t, h.notes[0], "500 anonymous requests")
}

func TestHintPrintedOncePerRun(t *testing.T) {
	hinted := anon(`{"hits":[{"san":"a.example.com"}],"next_cursor":"","upgrade_hint":{"reason":"truncated","message":"Showing the first 1,000 names.","signup_url":"https://app.hexawatch.eu/signup?ref=subfinder"}}`)
	hinted.headers["X-Hexawatch-Min-Interval-Ms"] = "0"
	h := newHarness(t, "", hinted, hinted)
	h.run("example.com")
	h.run("example.org")
	require.Equal(t, []string{"Hexawatch: Showing the first 1,000 names. https://app.hexawatch.eu/signup?ref=subfinder"}, h.notes)
}

func TestKeylessLineOncePerRun(t *testing.T) {
	empty := anon(`{"hits":[],"next_cursor":""}`)
	h := newHarness(t, "", empty)
	names, errs := h.run("example.com")
	require.Empty(t, names)
	require.Empty(t, errs)
	require.Equal(t, []string{"Hexawatch: used without a key, at one request every 5 seconds. A free key (no card) or a paid plan goes faster and deeper: https://app.hexawatch.eu/signup?ref=subfinder"}, h.notes)
}

func TestNonJSONReplyIsOneError(t *testing.T) {
	h := newHarness(t, "crt_live_test", reply{status: http.StatusBadGateway, body: "<html>502 Bad Gateway</html>"})
	names, errs := h.run("example.com")
	require.Empty(t, names)
	require.Len(t, errs, 1)
}

func TestRefusedKeyIsOneError(t *testing.T) {
	h := newHarness(t, "crt_live_revoked", reply{status: http.StatusUnauthorized, body: `{"error":"invalid api key"}`})
	_, errs := h.run("example.com")
	require.Len(t, errs, 1)
	require.Contains(t, errs[0].Error(), "API key was refused")
	require.Len(t, h.fake.requests, 1)
}

func TestRateLimitedWithoutRetryAfterStops(t *testing.T) {
	h := newHarness(t, "crt_live_test", reply{status: http.StatusTooManyRequests, body: "Too Many Requests"})
	start := time.Now()
	names, errs := h.run("example.com")
	require.Empty(t, names)
	require.Empty(t, errs)
	require.Len(t, h.fake.requests, 1)
	require.Less(t, time.Since(start), time.Second)
}

// subfinder builds a new Source for every domain of a run, so the pacing,
// the spent quota and the one notice must hold across instances.
func TestRunStateSpansSourceInstances(t *testing.T) {
	quota := reply{status: http.StatusTooManyRequests,
		body:    `{"error":"quota_exceeded","message":"Monthly cap reached.","retry_after_seconds":86000}`,
		headers: map[string]string{"Retry-After": "86000"}}
	h := newHarness(t, "", quota)
	h.run("example.com")
	h.source = &Source{} // the next domain gets a fresh instance
	h.run("example.org")
	require.Len(t, h.fake.requests, 1, "no request after the quota is spent, even from a new instance")
	require.Len(t, h.notes, 1)
}

func TestOneNoticeAcrossSourceInstances(t *testing.T) {
	empty := anon(`{"hits":[],"next_cursor":""}`)
	empty.headers["X-Hexawatch-Min-Interval-Ms"] = "0"
	h := newHarness(t, "", empty, empty)
	h.run("example.com")
	h.source = &Source{}
	h.run("example.org")
	require.Len(t, h.notes, 1)
}

// subfinder enumerates several domains at once (-t, default 10): the runs
// share one spacing and one quota.
func runConcurrently(h *harness, domains ...string) {
	var wg sync.WaitGroup
	for _, d := range domains {
		wg.Add(1)
		go func() { defer wg.Done(); h.run(d) }()
	}
	wg.Wait()
}

func gaps(at []time.Time) []time.Duration {
	sorted := append([]time.Time(nil), at...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Before(sorted[j]) })
	var out []time.Duration
	for i := 1; i < len(sorted); i++ {
		out = append(out, sorted[i].Sub(sorted[i-1]))
	}
	return out
}

func TestConcurrentDomainsKeepTheSpacing(t *testing.T) {
	paced := reply{status: http.StatusOK, body: `{"hits":[],"next_cursor":""}`, headers: map[string]string{"X-Hexawatch-Min-Interval-Ms": "150"}}
	h := newHarness(t, "crt_live_test", paced, paced, paced)
	run.interval, run.learned = 150*time.Millisecond, true
	runConcurrently(h, "example.com", "example.org", "example.net")
	require.Len(t, h.fake.at, 3)
	for _, g := range gaps(h.fake.at) {
		require.GreaterOrEqual(t, g, 140*time.Millisecond)
	}
}

func TestConcurrentKeylessFirstRequestsAreSpaced(t *testing.T) {
	empty := reply{status: http.StatusOK, body: `{"hits":[],"next_cursor":""}`, headers: map[string]string{"X-Hexawatch-Min-Interval-Ms": "150"}}
	h := newHarness(t, "", empty, empty)
	runConcurrently(h, "example.com", "example.org")
	require.Len(t, h.fake.at, 2)
	require.GreaterOrEqual(t, gaps(h.fake.at)[0], 140*time.Millisecond)
}

func TestConcurrentDomainsStopAfterTheQuota(t *testing.T) {
	quota := reply{status: http.StatusTooManyRequests,
		body:    `{"error":"quota_exceeded","message":"Monthly cap reached.","retry_after_seconds":86000}`,
		headers: map[string]string{"Retry-After": "86000", "X-Hexawatch-Min-Interval-Ms": "50"}}
	h := newHarness(t, "crt_live_test", quota, quota, quota)
	run.interval, run.learned = 50*time.Millisecond, true
	runConcurrently(h, "example.com", "example.org", "example.net")
	require.Len(t, h.fake.requests, 1)
	require.Len(t, h.notes, 1)
}

// The API's bucket holds one request: arriving a hair early is refused, so
// requests leave a margin over the announced interval.
func TestSpacingKeepsAMarginOverTheInterval(t *testing.T) {
	paced := reply{status: http.StatusOK, body: `{"hits":[],"next_cursor":""}`, headers: map[string]string{"X-Hexawatch-Min-Interval-Ms": "200"}}
	h := newHarness(t, "crt_live_test", paced, paced)
	run.interval, run.learned = 200*time.Millisecond, true
	runConcurrently(h, "example.com", "example.org")
	require.GreaterOrEqual(t, gaps(h.fake.at)[0], 209*time.Millisecond)
}

// Before the first answer a run does not know its plan: one request goes
// out, the others wait for it, so a spent quota stops them all.
func TestConcurrentKeyedFirstRequestsWaitForTheFirstAnswer(t *testing.T) {
	quota := reply{status: http.StatusTooManyRequests,
		body:    `{"error":"quota_exceeded","message":"Monthly cap reached.","retry_after_seconds":86000}`,
		headers: map[string]string{"Retry-After": "86000", "X-Hexawatch-Min-Interval-Ms": "1000"}}
	h := newHarness(t, "crt_live_test", quota, quota)
	runConcurrently(h, "example.com", "example.org")
	require.Len(t, h.fake.requests, 1)
}

// Programs that embed subfinder live longer than a month: a spent quota
// stops the source until the API's Retry-After, not for good.
func TestQuotaStopEndsWhenRetryAfterRunsOut(t *testing.T) {
	quota := reply{status: http.StatusTooManyRequests,
		body:    `{"error":"quota_exceeded","message":"Monthly cap reached.","retry_after_seconds":3600}`,
		headers: map[string]string{"Retry-After": "3600", "X-Hexawatch-Min-Interval-Ms": "0"}}
	fine := reply{status: http.StatusOK, body: `{"hits":[{"san":"a.example.com"}],"next_cursor":""}`, headers: map[string]string{"X-Hexawatch-Min-Interval-Ms": "0"}}
	h := newHarness(t, "crt_live_test", quota, fine)
	clock := time.Now()
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = time.Now })
	h.run("example.com")
	h.run("example.com")
	require.Len(t, h.fake.requests, 1, "still spent")
	clock = clock.Add(3601 * time.Second)
	names, _ := h.run("example.com")
	require.Equal(t, []string{"a.example.com"}, names)
}

// A revoked key is refused once: later domains of the run skip quietly
// instead of each sending a request and printing the same warning.
func TestRefusedKeyStopsTheRun(t *testing.T) {
	refused := reply{status: http.StatusUnauthorized, body: `{"error":"invalid api key"}`}
	h := newHarness(t, "crt_live_revoked", refused, refused, refused)
	_, first := h.run("example.com")
	_, second := h.run("example.org")
	require.Len(t, first, 1)
	require.Empty(t, second)
	require.Len(t, h.fake.requests, 1)
}

// A reply without the interval header (a proxy's 502) keeps the spacing
// the API announced earlier, so concurrent domains do not burst.
func TestReplyWithoutHeaderKeepsTheLearnedInterval(t *testing.T) {
	h := newHarness(t, "crt_live_test", reply{status: http.StatusBadGateway, body: "<html>bad gateway</html>"})
	run.interval, run.learned = 300*time.Millisecond, true
	h.run("example.com")
	require.Equal(t, 300*time.Millisecond, run.interval)
}
