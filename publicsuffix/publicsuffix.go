package publicsuffix

import (
	"net"
	"strings"

	xpublicsuffix "golang.org/x/net/publicsuffix"
)

type EffectiveTLDProvider interface {
	EffectiveTLDPlusOne(host string) (string, error)
}

type Provider struct{}

func NewProvider() Provider { return Provider{} }

func (Provider) EffectiveTLDPlusOne(host string) (string, error) {
	host = normalizeHost(host)
	if host == "" || net.ParseIP(host) != nil {
		return host, nil
	}
	etld1, err := xpublicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host, nil
	}
	return etld1, nil
}

func IsRegistrableDomainOrSubdomain(rpID, originHost string) bool {
	return IsRegistrableDomainOrSubdomainWithProvider(NewProvider(), rpID, originHost)
}

func IsRegistrableDomainOrSubdomainWithProvider(provider EffectiveTLDProvider, rpID, originHost string) bool {
	rpID = normalizeHost(rpID)
	originHost = normalizeHost(originHost)
	if rpID == "" || originHost == "" {
		return false
	}
	if originHost != rpID && !strings.HasSuffix(originHost, "."+rpID) {
		return false
	}
	if net.ParseIP(rpID) != nil {
		return true
	}
	if provider == nil {
		provider = NewProvider()
	}
	_, err := provider.EffectiveTLDPlusOne(rpID)
	return err == nil
}

func normalizeHost(host string) string {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host
}
