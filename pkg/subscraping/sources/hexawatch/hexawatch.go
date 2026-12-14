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
const (
	searchURL = "https://api.hexawatch.eu/api/search"
	pageSize  = 10000
)

type searchResponse struct {
	Hits []struct {
		SAN string `json:"san"`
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
				// A wildcard certificate still names its parent: *.dev.example.com gives dev.example.com.
				for _, sub := range session.Extractor.Extract(strings.TrimPrefix(hit.SAN, "*.")) {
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
			if page.NextCursor == "" {
				return
			}
			cursor = page.NextCursor
		}
	}()

	return results
}

// fetch gets one page. Errors carry the API's own message, such as a
// spent daily quota, and are not retried.
func (s *Source) fetch(ctx context.Context, domain, cursor string, session *subscraping.Session, keys *subscraping.KeyRing[string], stats *subscraping.Statistics) (*searchResponse, error) {
	query := url.Values{"q": {"*." + domain}, "limit": {strconv.Itoa(pageSize)}, "client": {"subfinder"}}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	endpoint := searchURL + "?" + query.Encode()

	resp, err := keys.Do(session, func(key string) (*http.Response, error) {
		headers := map[string]string{"User-Agent": "subfinder", "Accept": "application/json"}
		if key != "" {
			headers["Authorization"] = "Bearer " + key
		}
		stats.Requests++
		return session.Get(ctx, endpoint, "", headers)
	})
	if resp == nil {
		return nil, err
	}
	defer session.DiscardHTTPResponse(resp)
	if err != nil {
		var apiErr errorResponse
		if jsoniter.NewDecoder(resp.Body).Decode(&apiErr) == nil && apiErr.Message != "" {
			return nil, fmt.Errorf("%s: %w", apiErr.Message, err)
		}
		return nil, err
	}
	var page searchResponse
	if err := jsoniter.NewDecoder(resp.Body).Decode(&page); err != nil {
		return nil, fmt.Errorf("hexawatch sent a reply that is not JSON: %w", err)
	}
	return &page, nil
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
