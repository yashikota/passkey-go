package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/yashikota/passkey-go/publicsuffix"
	"github.com/yashikota/passkey-go/types"
)

type UnverifiedAssetLink struct {
	PackageName           string
	SHA256CertFingerprint []byte
	Host                  string
	AssetLinkURL          *url.URL
}

type AndroidAssetLinkValidationError string

func (e AndroidAssetLinkValidationError) Error() string { return string(e) }

const (
	ErrInvalidFingerprint  AndroidAssetLinkValidationError = "invalid android certificate fingerprint"
	ErrInvalidAssetLinkURL AndroidAssetLinkValidationError = "invalid android asset link url"
	ErrAssetLinkNotFound   AndroidAssetLinkValidationError = "android asset link statement not found"
)

type AssetLinkFetcher interface {
	FetchAssetLinks(context.Context, *url.URL) ([]AndroidAssetLinkStatement, error)
}

type HTTPAssetLinkFetcher struct {
	Client *http.Client
}

type AndroidAssetLinkStatement struct {
	Relation []string               `json:"relation"`
	Target   AndroidAssetLinkTarget `json:"target"`
}

type AndroidAssetLinkTarget struct {
	Namespace              string   `json:"namespace"`
	PackageName            string   `json:"package_name"`
	SHA256CertFingerprints []string `json:"sha256_cert_fingerprints"`
	Site                   string   `json:"site,omitempty"`
}

func (f HTTPAssetLinkFetcher) FetchAssetLinks(ctx context.Context, u *url.URL) ([]AndroidAssetLinkStatement, error) {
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
		return nil, errors.New("assetlinks fetch failed")
	}
	var statements []AndroidAssetLinkStatement
	if err := json.NewDecoder(resp.Body).Decode(&statements); err != nil {
		return nil, err
	}
	return statements, nil
}

func NewUnverifiedAssetLink(packageName, fingerprint, host string, assetLinkURL *url.URL) (*UnverifiedAssetLink, error) {
	if !validAssetLinkURL(assetLinkURL) {
		return nil, ErrInvalidAssetLinkURL
	}
	decoded, err := ValidFingerprint(fingerprint)
	if err != nil {
		return nil, err
	}
	return &UnverifiedAssetLink{
		PackageName:           packageName,
		SHA256CertFingerprint: decoded,
		Host:                  host,
		AssetLinkURL:          assetLinkURL,
	}, nil
}

func (a *UnverifiedAssetLink) Origin() string {
	return "android:apk-key-hash:" + base64.RawURLEncoding.EncodeToString(a.SHA256CertFingerprint)
}

func (a *UnverifiedAssetLink) Validate(ctx context.Context, fetcher AssetLinkFetcher) error {
	if a == nil {
		return ErrAssetLinkNotFound
	}
	if fetcher == nil {
		fetcher = HTTPAssetLinkFetcher{}
	}
	statements, err := fetcher.FetchAssetLinks(ctx, a.AssetLinkURL)
	if err != nil {
		return err
	}
	for _, statement := range statements {
		if !assetLinkRelationAllowsCredentials(statement.Relation) {
			continue
		}
		if statement.Target.Namespace != "android_app" {
			continue
		}
		if statement.Target.PackageName != a.PackageName {
			continue
		}
		for _, fingerprint := range statement.Target.SHA256CertFingerprints {
			decoded, err := ValidFingerprint(fingerprint)
			if err != nil {
				continue
			}
			if bytes.Equal(decoded, a.SHA256CertFingerprint) {
				return nil
			}
		}
	}
	return ErrAssetLinkNotFound
}

func assetLinkRelationAllowsCredentials(relations []string) bool {
	for _, relation := range relations {
		switch relation {
		case "delegate_permission/common.get_login_creds",
			"delegate_permission/common.handle_all_urls":
			return true
		}
	}
	return false
}

func validateAndroidRPID(provider publicsuffix.EffectiveTLDProvider, link *UnverifiedAssetLink, requested *string) (string, error) {
	if link == nil {
		return "", types.NewWebAuthnError(types.WebAuthnErrorSecurity, "android asset link is nil")
	}
	rpID := strings.TrimSuffix(strings.ToLower(link.Host), ".")
	if requested != nil && *requested != "" {
		requestedRPID := strings.TrimSuffix(strings.ToLower(*requested), ".")
		if !publicsuffix.IsRegistrableDomainOrSubdomainWithProvider(provider, requestedRPID, rpID) {
			return "", types.NewWebAuthnError(types.WebAuthnErrorSecurity, "android rp id is not valid for asset link host")
		}
		rpID = requestedRPID
	}
	if !publicsuffix.IsRegistrableDomainOrSubdomainWithProvider(provider, rpID, rpID) {
		return "", types.NewWebAuthnError(types.WebAuthnErrorSecurity, "android rp id is invalid")
	}
	return rpID, nil
}

func ValidFingerprint(fingerprint string) ([]byte, error) {
	parts := strings.Split(fingerprint, ":")
	if len(parts) != 32 {
		return nil, ErrInvalidFingerprint
	}
	out := make([]byte, 0, 32)
	for _, part := range parts {
		if len(part) != 2 || part != strings.ToUpper(part) {
			return nil, ErrInvalidFingerprint
		}
		b, err := hex.DecodeString(part)
		if err != nil || len(b) != 1 {
			return nil, errors.Join(ErrInvalidFingerprint, err)
		}
		out = append(out, b[0])
	}
	return out, nil
}

func validAssetLinkURL(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && u.Path == "/.well-known/assetlinks.json"
}
