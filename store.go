package siauth

import (
	"fmt"
	"sync"

	"google.golang.org/protobuf/proto"
)

// Store abstracts persistence for siauth so any backend (SQLite, Postgres, memory, etc.) can be swapped in.
type Store interface {
	GetUser(username string) (*ProtoUser, error)
	PutUser(user *ProtoUser) error
	DeleteUser(username string) error

	GetToken(key string) (*Token, error)
	PutToken(key string, token *Token) error
	DeleteToken(key string) error
	DeleteUserTokens(username string) error
	ListUserTokens(username string) ([]*Token, error)

	GetAuthCode(code string) (*AuthCode, error)
	PutAuthCode(code *AuthCode) error
	DeleteAuthCode(code string) error

	GetOIDCMapping(providerName, providerSub string) (*ProtoOIDCUserMapping, error)
	PutOIDCMapping(mapping *ProtoOIDCUserMapping) error
	DeleteOIDCMapping(providerName, providerSub string) error
	ListOIDCMappingsByUser(username string) ([]*ProtoOIDCUserMapping, error)

	Close() error
}

// MemoryStore is a thread-safe in-memory Store implementation (useful for tests and ephemeral dev).
type MemoryStore struct {
	mu           sync.RWMutex
	users        map[string]*ProtoUser
	tokens       map[string]*Token
	authCodes    map[string]*AuthCode
	oidcMappings map[string]*ProtoOIDCUserMapping
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		users:        make(map[string]*ProtoUser),
		tokens:       make(map[string]*Token),
		authCodes:    make(map[string]*AuthCode),
		oidcMappings: make(map[string]*ProtoOIDCUserMapping),
	}
}

func (m *MemoryStore) GetUser(username string) (*ProtoUser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.users[username]
	if !ok {
		return nil, nil
	}
	return proto.Clone(u).(*ProtoUser), nil
}

func (m *MemoryStore) PutUser(user *ProtoUser) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users[user.Username] = proto.Clone(user).(*ProtoUser)
	return nil
}

func (m *MemoryStore) DeleteUser(username string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.users, username)
	return nil
}

func (m *MemoryStore) GetToken(key string) (*Token, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tokens[key]
	if !ok {
		return nil, nil
	}
	return proto.Clone(t).(*Token), nil
}

func (m *MemoryStore) PutToken(key string, token *Token) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[key] = proto.Clone(token).(*Token)
	return nil
}

func (m *MemoryStore) DeleteToken(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.tokens, key)
	return nil
}

func (m *MemoryStore) DeleteUserTokens(username string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, t := range m.tokens {
		if t.Username == username {
			delete(m.tokens, k)
		}
	}
	return nil
}

func (m *MemoryStore) ListUserTokens(username string) ([]*Token, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*Token
	for _, t := range m.tokens {
		if t.Username == username {
			out = append(out, proto.Clone(t).(*Token))
		}
	}
	return out, nil
}

func (m *MemoryStore) GetAuthCode(code string) (*AuthCode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ac, ok := m.authCodes[code]
	if !ok {
		return nil, nil
	}
	return proto.Clone(ac).(*AuthCode), nil
}

func (m *MemoryStore) PutAuthCode(code *AuthCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.authCodes[code.Code] = proto.Clone(code).(*AuthCode)
	return nil
}

func (m *MemoryStore) DeleteAuthCode(code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.authCodes, code)
	return nil
}

func (m *MemoryStore) GetOIDCMapping(providerName, providerSub string) (*ProtoOIDCUserMapping, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.oidcMappings[makeOIDCMappingKey(providerName, providerSub)]
	if !ok {
		return nil, nil
	}
	return proto.Clone(v).(*ProtoOIDCUserMapping), nil
}

func (m *MemoryStore) PutOIDCMapping(mapping *ProtoOIDCUserMapping) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := makeOIDCMappingKey(mapping.ProviderName, mapping.ProviderSub)
	m.oidcMappings[k] = proto.Clone(mapping).(*ProtoOIDCUserMapping)
	return nil
}

func (m *MemoryStore) DeleteOIDCMapping(providerName, providerSub string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.oidcMappings, makeOIDCMappingKey(providerName, providerSub))
	return nil
}

func (m *MemoryStore) ListOIDCMappingsByUser(username string) ([]*ProtoOIDCUserMapping, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*ProtoOIDCUserMapping
	for _, v := range m.oidcMappings {
		if v.Username == username {
			out = append(out, proto.Clone(v).(*ProtoOIDCUserMapping))
		}
	}
	return out, nil
}

func (m *MemoryStore) Close() error { return nil }

func makeOIDCMappingKey(providerName, providerSub string) string {
	return fmt.Sprintf("%s:%s", providerName, providerSub)
}
