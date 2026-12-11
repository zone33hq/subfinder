// Package hexawatch logic
package hexawatch

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	jsoniter "github.com/json-iterator/go"

	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
)

// Hexawatch searches the Certificate Transparency logs. Without a key it
// returns the first 1,000 names per domain; with a key, pages of up to
// 10,000 that the cursor follows as deep as the plan allows.
const searchURL = "https://api.hexawatch.eu/api/search"

const (
	pageSize = 10000
	// A 429 with a short Retry-After means a burst was spent: wait and
	// retry, a few times. A longer one (a spent daily or monthly quota)
	// ends the search for this domain.
	maxRetries   = 3
	maxRetryWait = 10 * time.Second
)

type searchResponse struct {
	Hits []struct {
		SAN     string   `json:"san"`
		AllSANs []string `json:"all_sans"`
	} `json:"hits"`
	NextCursor string `json:"next_cursor"`
}

type errorResponse struct {
	Message string `json:"message"`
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
	keys := subscraping.NewKeyRing(s.apiKeys)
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

		seen := make(map[string]struct{})
		cursor := ""
		for {
			page, err := s.fetch(ctx, domain, cursor, session, keys, &stats)
			if err != nil {
				if ctx.Err() == nil {
					results <- subscraping.Result{Source: s.Name(), Type: subscraping.Error, Error: err}
					stats.Errors++
				}
				return
			}
			for _, hit := range page.Hits {
				for _, name := range append([]string{hit.SAN}, hit.AllSANs...) {
					// A wildcard certificate still names its parent: *.dev.example.com gives dev.example.com.
					for _, sub := range session.Extractor.Extract(strings.TrimPrefix(name, "*.")) {
						if _, dup := seen[sub]; dup {
							continue
						}
						seen[sub] = struct{}{}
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
				return
			}
			cursor = page.NextCursor
		}
	}()

	return results
}

// fetch gets one page, waiting out short Retry-After answers.
func (s *Source) fetch(ctx context.Context, domain, cursor string, session *subscraping.Session, keys *subscraping.KeyRing[string], stats *subscraping.Statistics) (*searchResponse, error) {
	query := url.Values{"q": {"*." + domain}, "limit": {strconv.Itoa(pageSize)}, "client": {"subfinder"}}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	endpoint := searchURL + "?" + query.Encode()

	for attempt := 0; ; attempt++ {
		resp, err := keys.Do(session, func(key string) (*http.Response, error) {
			headers := map[string]string{"User-Agent": "subfinder", "Accept": "application/json"}
			if key != "" {
				headers["Authorization"] = "Bearer " + key
			}
			stats.Requests++
			return session.Get(ctx, endpoint, "", headers)
		})
		if err == nil {
			var page searchResponse
			decodeErr := jsoniter.NewDecoder(resp.Body).Decode(&page)
			session.DiscardHTTPResponse(resp)
			if decodeErr != nil {
				return nil, fmt.Errorf("hexawatch sent a reply that is not JSON: %w", decodeErr)
			}
			return &page, nil
		}
		if resp == nil {
			return nil, err
		}
		wait, retryable := retryAfter(resp)
		var apiErr errorResponse
		_ = jsoniter.NewDecoder(resp.Body).Decode(&apiErr)
		session.DiscardHTTPResponse(resp)
		if !retryable || attempt == maxRetries {
			if apiErr.Message != "" {
				return nil, fmt.Errorf("%s: %w", apiErr.Message, err)
			}
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// retryAfter reports how long a 429 asks to wait, and whether that is
// short enough to wait for.
func retryAfter(resp *http.Response) (time.Duration, bool) {
	if resp.StatusCode != http.StatusTooManyRequests {
		return 0, false
	}
	secs, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After")))
	if err != nil || secs < 0 {
		return 0, false
	}
	wait := time.Duration(secs) * time.Second
	return wait, wait <= maxRetryWait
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

func (s *Source) Statistics() subscraping.Statistics {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}
