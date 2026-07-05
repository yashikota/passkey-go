package authenticator

import (
	"context"
	"sync"

	"github.com/yashikota/passkey-go/types"
)

type StoreInfo struct {
	Discoverability DiscoverabilitySupport
}

type DiscoverabilitySupport int

const (
	DiscoverabilityUnsupported DiscoverabilitySupport = iota
	DiscoverabilityPreferred
	DiscoverabilityRequired
)

type CredentialStore interface {
	Info(context.Context) (StoreInfo, error)
	SaveCredential(context.Context, *types.Passkey) error
	FindCredentials(context.Context, string, []types.PublicKeyCredentialDescriptor) ([]*types.Passkey, error)
	UpdateCredential(context.Context, *types.Passkey) error
}

type MemoryStore struct {
	mu          sync.RWMutex
	credentials map[string]*types.Passkey
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{credentials: make(map[string]*types.Passkey)}
}

func (s *MemoryStore) Info(context.Context) (StoreInfo, error) {
	return StoreInfo{Discoverability: DiscoverabilityPreferred}, nil
}

func (s *MemoryStore) SaveCredential(_ context.Context, p *types.Passkey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.Discoverable {
		for id, existing := range s.credentials {
			if existing.RPID == p.RPID && string(existing.User.ID) == string(p.User.ID) {
				delete(s.credentials, id)
			}
		}
	}
	cp := *p
	s.credentials[string(p.CredentialID)] = &cp
	return nil
}

func (s *MemoryStore) UpdateCredential(ctx context.Context, p *types.Passkey) error {
	return s.SaveCredential(ctx, p)
}

func (s *MemoryStore) FindCredentials(_ context.Context, rpID string, allow []types.PublicKeyCredentialDescriptor) ([]*types.Passkey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	allowed := map[string]bool{}
	for _, descriptor := range allow {
		allowed[string(descriptor.ID)] = true
	}
	var out []*types.Passkey
	for _, p := range s.credentials {
		if p.RPID != rpID {
			continue
		}
		if len(allowed) > 0 {
			if !allowed[string(p.CredentialID)] {
				continue
			}
		} else if !p.Discoverable {
			continue
		}
		cp := *p
		out = append(out, &cp)
	}
	return out, nil
}
