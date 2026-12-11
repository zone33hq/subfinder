package hexawatch

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type rewriteTransport struct {
	target *url.URL
}

func (r *rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = r.target.Scheme
	req.URL.Host = r.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

func newTestSession(t *testing.T, server *httptest.Server, domain string, maxResults int) *subscraping.Session {
	t.Helper()
	target, err := url.Parse(server.URL)
	require.NoError(t, err)

	extractor, err := subscraping.NewSubdomainExtractor(domain)
	require.NoError(t, err)

	mrl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key:         "hexawatch",
		IsUnlimited: false,
		MaxCount:    math.MaxInt32,
		Duration:    time.Millisecond,
	})
	require.NoError(t, err)

	return &subscraping.Session{
		Client:           &http.Client{Transport: &rewriteTransport{target: target}, Timeout: 5 * time.Second},
		MultiRateLimiter: mrl,
		Extractor:        extractor,
		MaxResults:       maxResults,
	}
}

func runSourceCtx(t *testing.T, ctx context.Context, source *Source, session *subscraping.Session, domain string) (subs []string, errs []error) {
	t.Helper()
	ctx = context.WithValue(ctx, subscraping.CtxSourceArg, "hexawatch")
	for r := range source.Run(ctx, domain, session) {
		switch r.Type {
		case subscraping.Subdomain:
			subs = append(subs, r.Value)
		case subscraping.Error:
			errs = append(errs, r.Error)
		}
	}
	return
}

func runSource(t *testing.T, source *Source, session *subscraping.Session, domain string) ([]string, []error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return runSourceCtx(t, ctx, source, session, domain)
}

func TestHexawatchSource_Metadata(t *testing.T) {
	source := &Source{}
	assert.Equal(t, "hexawatch", source.Name())
	assert.True(t, source.IsDefault())
	assert.False(t, source.HasRecursiveSupport())
	assert.False(t, source.NeedsKey())
	assert.Equal(t, subscraping.OptionalKey, source.KeyRequirement())
}

func TestHexawatchSource_Keyless(t *testing.T) {
	const domain = "example.com"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/search", r.URL.Path)
		assert.Equal(t, "*."+domain, r.URL.Query().Get("q"))
		assert.Equal(t, "subfinder", r.URL.Query().Get("client"))
		assert.Equal(t, "10000", r.URL.Query().Get("limit"))
		assert.Empty(t, r.URL.Query().Get("cursor"))
		assert.Empty(t, r.Header.Get("Authorization"))
		_, _ = fmt.Fprint(w, `{"hits":[
			{"san":"www.example.com","all_sans":["www.example.com","api.example.com"]},
			{"san":"*.dev.example.com"},
			{"san":"www.example.com"},
			{"san":"other.org"}
		],"next_cursor":""}`)
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	subs, errs := runSource(t, source, newTestSession(t, server, domain, 0), domain)

	assert.Empty(t, errs)
	assert.ElementsMatch(t, []string{"www.example.com", "api.example.com", "dev.example.com"}, subs)
	assert.Equal(t, 3, source.Statistics().Results)
	assert.Equal(t, 1, source.Statistics().Requests)
}

func TestHexawatchSource_KeyFollowsTheCursor(t *testing.T) {
	const domain = "example.com"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer test-key", r.Header.Get("Authorization"))
		switch calls.Add(1) {
		case 1:
			assert.Empty(t, r.URL.Query().Get("cursor"))
			_, _ = fmt.Fprint(w, `{"hits":[{"san":"a.example.com"}],"next_cursor":"c2"}`)
		case 2:
			assert.Equal(t, "c2", r.URL.Query().Get("cursor"))
			_, _ = fmt.Fprint(w, `{"hits":[{"san":"b.example.com"}],"next_cursor":""}`)
		default:
			t.Errorf("unexpected request %d", calls.Load())
		}
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newTestSession(t, server, domain, 0), domain)

	assert.Empty(t, errs)
	assert.ElementsMatch(t, []string{"a.example.com", "b.example.com"}, subs)
	assert.Equal(t, int32(2), calls.Load())
}

func TestHexawatchSource_MaxResultsStopsPaging(t *testing.T) {
	const domain = "example.com"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = fmt.Fprint(w, `{"hits":[{"san":"a.example.com"},{"san":"b.example.com"}],"next_cursor":"more"}`)
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	source.AddApiKeys([]string{"test-key"})
	subs, errs := runSource(t, source, newTestSession(t, server, domain, 1), domain)

	assert.Empty(t, errs)
	assert.Len(t, subs, 1)
	assert.Equal(t, int32(1), calls.Load())
}

// A short Retry-After (a burst spent) is waited out and the request retried.
func TestHexawatchSource_ShortRetryAfterIsHonoured(t *testing.T) {
	const domain = "example.com"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprint(w, `{"error":"rate_limited","retry_after_seconds":1}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"hits":[{"san":"a.example.com"}],"next_cursor":""}`)
	}))
	t.Cleanup(server.Close)

	start := time.Now()
	subs, errs := runSource(t, &Source{}, newTestSession(t, server, domain, 0), domain)

	assert.Empty(t, errs)
	assert.Equal(t, []string{"a.example.com"}, subs)
	assert.Equal(t, int32(2), calls.Load())
	assert.GreaterOrEqual(t, time.Since(start), time.Second)
}

// A spent daily quota answers with a long Retry-After: no retry, and one
// error that carries the API's explanation and the status code.
func TestHexawatchSource_SpentQuotaStops(t *testing.T) {
	const domain = "example.com"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "9383")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprint(w, `{"error":"quota_exceeded","message":"You've used the 100 requests allowed per IP today without a key.","retry_after_seconds":9383}`)
	}))
	t.Cleanup(server.Close)

	subs, errs := runSource(t, &Source{}, newTestSession(t, server, domain, 0), domain)

	assert.Empty(t, subs)
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0].Error(), "100 requests allowed per IP today")
	var statusErr *subscraping.StatusCodeError
	require.True(t, errors.As(errs[0], &statusErr))
	assert.Equal(t, http.StatusTooManyRequests, statusErr.StatusCode)
	assert.Equal(t, int32(1), calls.Load())
}

// Retries on short Retry-After are bounded.
func TestHexawatchSource_RetriesAreBounded(t *testing.T) {
	const domain = "example.com"
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprint(w, `{"error":"rate_limited"}`)
	}))
	t.Cleanup(server.Close)

	_, errs := runSource(t, &Source{}, newTestSession(t, server, domain, 0), domain)

	require.Len(t, errs, 1)
	assert.Equal(t, int32(1+maxRetries), calls.Load())
}

func TestHexawatchSource_RefusedKey(t *testing.T) {
	const domain = "example.com"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = fmt.Fprint(w, `{"error":"unauthorized","message":"Invalid or revoked API key."}`)
	}))
	t.Cleanup(server.Close)

	source := &Source{}
	source.AddApiKeys([]string{"revoked"})
	subs, errs := runSource(t, source, newTestSession(t, server, domain, 0), domain)

	assert.Empty(t, subs)
	require.Len(t, errs, 1)
	var statusErr *subscraping.StatusCodeError
	require.True(t, errors.As(errs[0], &statusErr))
	assert.Equal(t, http.StatusUnauthorized, statusErr.StatusCode)
}

func TestHexawatchSource_NotJSON(t *testing.T) {
	const domain = "example.com"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "<html>maintenance</html>")
	}))
	t.Cleanup(server.Close)

	subs, errs := runSource(t, &Source{}, newTestSession(t, server, domain, 0), domain)

	assert.Empty(t, subs)
	assert.Len(t, errs, 1)
}

// Cancelling the run while waiting out a Retry-After returns at once.
func TestHexawatchSource_CancelWhileWaiting(t *testing.T) {
	const domain = "example.com"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "10")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, errs := runSourceCtx(t, ctx, &Source{}, newTestSession(t, server, domain, 0), domain)

	assert.Less(t, time.Since(start), 2*time.Second)
	assert.Empty(t, errs)
}
