package siauth

import (
	"errors"
	"fmt"
	"time"

	"github.com/germtb/protodb"
)

var ErrOIDCMappingNotFound = errors.New("OIDC user mapping not found")

// OIDCUserMapping stores the relationship between OIDC provider identities and local users.
type OIDCUserMapping struct {
	ProviderName string // e.g., "google", "github"
	ProviderSub  string // Provider's unique user ID
	Username     string // Local username
	CreatedAt    int64  // Unix milliseconds
}

// OIDCUserMappingStore manages OIDC identity mappings.
type OIDCUserMappingStore struct {
	store *protodb.Store[*ProtoOIDCUserMapping]
}

func MakeOIDCUserMappingStore(namespace string) (*OIDCUserMappingStore, error) {
	return MakeOIDCUserMappingStoreWithRoot(namespace, "")
}

func MakeOIDCUserMappingStoreWithRoot(namespace string, root string) (*OIDCUserMappingStore, error) {
	db, err := openDB(root, []string{namespace}, "oidc_mappings")
	if err != nil {
		return nil, err
	}

	store := protodb.MakeStore[*ProtoOIDCUserMapping](db, nil, "username")
	return &OIDCUserMappingStore{store: store}, nil
}

// LinkIdentity creates a mapping between an OIDC identity and a local user.
func (s *OIDCUserMappingStore) LinkIdentity(providerName, providerSub, username string) error {
	key := makeOIDCMappingKey(providerName, providerSub)
	mapping := &ProtoOIDCUserMapping{
		ProviderName: providerName,
		ProviderSub:  providerSub,
		Username:     username,
		CreatedAt:    time.Now().UnixMilli(),
	}
	return s.store.Upsert(protodb.StoreEntryInput[*ProtoOIDCUserMapping]{
		Key:   key,
		Value: mapping,
	})
}

// GetUsername retrieves the local username for a given OIDC identity.
func (s *OIDCUserMappingStore) GetUsername(providerName, providerSub string) (string, error) {
	key := makeOIDCMappingKey(providerName, providerSub)
	mapping, err := s.store.Get(key)
	if err != nil {
		return "", err
	}
	if mapping == nil {
		return "", ErrOIDCMappingNotFound
	}
	return mapping.Username, nil
}

// GetIdentities retrieves all OIDC identities linked to a local user.
func (s *OIDCUserMappingStore) GetIdentities(username string) ([]*OIDCUserMapping, error) {
	entries, err := s.store.Query().
		Where("username", protodb.OpEqual, username).
		Exec()
	if err != nil {
		return nil, err
	}

	identities := make([]*OIDCUserMapping, 0, len(entries))
	for _, entry := range entries {
		identities = append(identities, &OIDCUserMapping{
			ProviderName: entry.ProviderName,
			ProviderSub:  entry.ProviderSub,
			Username:     entry.Username,
			CreatedAt:    entry.CreatedAt,
		})
	}
	return identities, nil
}

// UnlinkIdentity removes a mapping between an OIDC identity and a local user.
func (s *OIDCUserMappingStore) UnlinkIdentity(providerName, providerSub string) error {
	return s.store.Delete(makeOIDCMappingKey(providerName, providerSub))
}

func makeOIDCMappingKey(providerName, providerSub string) string {
	return fmt.Sprintf("%s:%s", providerName, providerSub)
}
