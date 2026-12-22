package siauth

import (
	"errors"
	"time"
)

var ErrOIDCMappingNotFound = errors.New("OIDC user mapping not found")

// OIDCUserMapping stores the relationship between OIDC provider identities and local users.
type OIDCUserMapping struct {
	ProviderName string
	ProviderSub  string
	Username     string
	CreatedAt    int64
}

// OIDCUserMappingStore manages OIDC identity mappings over a Store.
type OIDCUserMappingStore struct {
	store Store
}

func NewOIDCUserMappingStore(store Store) *OIDCUserMappingStore {
	return &OIDCUserMappingStore{store: store}
}

func (s *OIDCUserMappingStore) LinkIdentity(providerName, providerSub, username string) error {
	return s.store.PutOIDCMapping(&ProtoOIDCUserMapping{
		ProviderName: providerName,
		ProviderSub:  providerSub,
		Username:     username,
		CreatedAt:    time.Now().UnixMilli(),
	})
}

func (s *OIDCUserMappingStore) GetUsername(providerName, providerSub string) (string, error) {
	mapping, err := s.store.GetOIDCMapping(providerName, providerSub)
	if err != nil {
		return "", err
	}
	if mapping == nil {
		return "", ErrOIDCMappingNotFound
	}
	return mapping.Username, nil
}

func (s *OIDCUserMappingStore) GetIdentities(username string) ([]*OIDCUserMapping, error) {
	entries, err := s.store.ListOIDCMappingsByUser(username)
	if err != nil {
		return nil, err
	}
	identities := make([]*OIDCUserMapping, 0, len(entries))
	for _, e := range entries {
		identities = append(identities, &OIDCUserMapping{
			ProviderName: e.ProviderName,
			ProviderSub:  e.ProviderSub,
			Username:     e.Username,
			CreatedAt:    e.CreatedAt,
		})
	}
	return identities, nil
}

func (s *OIDCUserMappingStore) UnlinkIdentity(providerName, providerSub string) error {
	return s.store.DeleteOIDCMapping(providerName, providerSub)
}
