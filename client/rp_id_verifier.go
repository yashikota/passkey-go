package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/yashikota/passkey-go/publicsuffix"
	"github.com/yashikota/passkey-go/types"
)

const relatedOriginLabelLimit = 5

type RelatedOriginFetcher interface {
	FetchRelatedOrigins(context.Context, *url.URL) (*RelatedOriginResponse, error)
}

type RelatedOriginResponse struct {
	Payload  types.WellKnown
	FinalURL *url.URL
}

type HTTPRelatedOriginFetcher struct {
	Client *http.Client
}

func (f HTTPRelatedOriginFetcher) FetchRelatedOrigins(ctx context.Context, u *url.URL) (*RelatedOriginResponse, error) {
	client := f.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, errors.New("related origins fetch failed")
	}
	var payload types.WellKnown
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return &RelatedOriginResponse{Payload: payload, FinalURL: resp.Request.URL}, nil
}

func isRegistrableSuffixOrEqual(host, rpID string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	rpID = strings.TrimSuffix(strings.ToLower(rpID), ".")
	return host == rpID || strings.HasSuffix(host, "."+rpID)
}

func validateRelatedOrigins(ctx context.Context, provider publicsuffix.EffectiveTLDProvider, fetcher RelatedOriginFetcher, rpID, effectiveDomain string) (bool, error) {
	if fetcher == nil {
		return false, nil
	}
	if provider == nil {
		provider = publicsuffix.NewProvider()
	}
	wellKnown, err := url.Parse("https://" + rpID + "/.well-known/webauthn")
	if err != nil {
		return false, err
	}
	resp, err := fetcher.FetchRelatedOrigins(ctx, wellKnown)
	if err != nil {
		return false, err
	}
	if resp.FinalURL == nil || !isRegistrableSuffixOrEqual(resp.FinalURL.Hostname(), rpID) {
		return false, types.NewWebAuthnError(types.WebAuthnErrorSecurity, "related origins redirect escaped rp id")
	}
	labels := map[string]bool{}
	effectiveETLD1, err := provider.EffectiveTLDPlusOne(effectiveDomain)
	if err != nil {
		return false, err
	}
	requestingLabel := strings.SplitN(effectiveETLD1, ".", 2)[0]
	for _, raw := range resp.Payload.Origins {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		etld1, err := provider.EffectiveTLDPlusOne(host)
		if err != nil {
			continue
		}
		label := strings.SplitN(etld1, ".", 2)[0]
		labels[label] = true
		if len(labels) > relatedOriginLabelLimit {
			return false, types.NewWebAuthnError(types.WebAuthnErrorSecurity, "too many related origin labels")
		}
		if label == requestingLabel && host == effectiveDomain {
			return true, nil
		}
	}
	return false, nil
}
