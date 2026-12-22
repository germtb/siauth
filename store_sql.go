package siauth

import (
	"database/sql"
	"fmt"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"
)

// SQLDialect selects the SQL backend for SQLStore.
type SQLDialect int

const (
	DialectSQLite SQLDialect = iota
	DialectPostgres
)

// SQLStore persists siauth data over any standard *sql.DB (SQLite or PostgreSQL) without driver coupling.
type SQLStore struct {
	db      *sql.DB
	dialect SQLDialect
}

// NewSQLStore initializes siauth tables on db for the given SQL dialect.
func NewSQLStore(db *sql.DB, dialect SQLDialect) (*SQLStore, error) {
	blobType := "BLOB"
	switch dialect {
	case DialectSQLite:
		if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
			return nil, err
		}
	case DialectPostgres:
		blobType = "BYTEA"
	default:
		return nil, fmt.Errorf("siauth: unsupported SQL dialect %d", dialect)
	}

	stmts := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS siauth_users (
			username TEXT PRIMARY KEY,
			data %s NOT NULL
		)`, blobType),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS siauth_tokens (
			token_key TEXT PRIMARY KEY,
			username TEXT NOT NULL,
			data %s NOT NULL
		)`, blobType),
		`CREATE INDEX IF NOT EXISTS idx_siauth_tokens_username ON siauth_tokens(username)`,
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS siauth_auth_codes (
			code TEXT PRIMARY KEY,
			data %s NOT NULL
		)`, blobType),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS siauth_oidc_mappings (
			provider_name TEXT NOT NULL,
			provider_sub TEXT NOT NULL,
			username TEXT NOT NULL,
			data %s NOT NULL,
			PRIMARY KEY (provider_name, provider_sub)
		)`, blobType),
		`CREATE INDEX IF NOT EXISTS idx_siauth_oidc_username ON siauth_oidc_mappings(username)`,
	}

	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			return nil, err
		}
	}

	return &SQLStore{db: db, dialect: dialect}, nil
}

func (s *SQLStore) rebind(query string) string {
	if s.dialect != DialectPostgres {
		return query
	}
	var b strings.Builder
	b.Grow(len(query) + 8)
	n := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			n++
		} else {
			b.WriteByte(query[i])
		}
	}
	return b.String()
}

func (s *SQLStore) GetUser(username string) (*ProtoUser, error) {
	var raw []byte
	err := s.db.QueryRow(s.rebind("SELECT data FROM siauth_users WHERE username = ?"), username).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var u ProtoUser
	if err := proto.Unmarshal(raw, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

func (s *SQLStore) PutUser(user *ProtoUser) error {
	raw, err := proto.Marshal(user)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		s.rebind("INSERT INTO siauth_users(username, data) VALUES(?, ?) ON CONFLICT(username) DO UPDATE SET data = excluded.data"),
		user.Username, raw,
	)
	return err
}

func (s *SQLStore) DeleteUser(username string) error {
	_, err := s.db.Exec(s.rebind("DELETE FROM siauth_users WHERE username = ?"), username)
	return err
}

func (s *SQLStore) GetToken(key string) (*Token, error) {
	var raw []byte
	err := s.db.QueryRow(s.rebind("SELECT data FROM siauth_tokens WHERE token_key = ?"), key).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var tok Token
	if err := proto.Unmarshal(raw, &tok); err != nil {
		return nil, err
	}
	return &tok, nil
}

func (s *SQLStore) PutToken(key string, token *Token) error {
	raw, err := proto.Marshal(token)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		s.rebind("INSERT INTO siauth_tokens(token_key, username, data) VALUES(?, ?, ?) ON CONFLICT(token_key) DO UPDATE SET username = excluded.username, data = excluded.data"),
		key, token.Username, raw,
	)
	return err
}

func (s *SQLStore) DeleteToken(key string) error {
	_, err := s.db.Exec(s.rebind("DELETE FROM siauth_tokens WHERE token_key = ?"), key)
	return err
}

func (s *SQLStore) DeleteUserTokens(username string) error {
	_, err := s.db.Exec(s.rebind("DELETE FROM siauth_tokens WHERE username = ?"), username)
	return err
}

func (s *SQLStore) ListUserTokens(username string) ([]*Token, error) {
	rows, err := s.db.Query(s.rebind("SELECT data FROM siauth_tokens WHERE username = ?"), username)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var tokens []*Token
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var tok Token
		if err := proto.Unmarshal(raw, &tok); err != nil {
			return nil, err
		}
		tokens = append(tokens, &tok)
	}
	return tokens, rows.Err()
}

func (s *SQLStore) GetAuthCode(code string) (*AuthCode, error) {
	var raw []byte
	err := s.db.QueryRow(s.rebind("SELECT data FROM siauth_auth_codes WHERE code = ?"), code).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ac AuthCode
	if err := proto.Unmarshal(raw, &ac); err != nil {
		return nil, err
	}
	return &ac, nil
}

func (s *SQLStore) PutAuthCode(code *AuthCode) error {
	raw, err := proto.Marshal(code)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		s.rebind("INSERT INTO siauth_auth_codes(code, data) VALUES(?, ?) ON CONFLICT(code) DO UPDATE SET data = excluded.data"),
		code.Code, raw,
	)
	return err
}

func (s *SQLStore) DeleteAuthCode(code string) error {
	_, err := s.db.Exec(s.rebind("DELETE FROM siauth_auth_codes WHERE code = ?"), code)
	return err
}

func (s *SQLStore) GetOIDCMapping(providerName, providerSub string) (*ProtoOIDCUserMapping, error) {
	var raw []byte
	err := s.db.QueryRow(
		s.rebind("SELECT data FROM siauth_oidc_mappings WHERE provider_name = ? AND provider_sub = ?"),
		providerName, providerSub,
	).Scan(&raw)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m ProtoOIDCUserMapping
	if err := proto.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *SQLStore) PutOIDCMapping(mapping *ProtoOIDCUserMapping) error {
	raw, err := proto.Marshal(mapping)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		s.rebind("INSERT INTO siauth_oidc_mappings(provider_name, provider_sub, username, data) VALUES(?, ?, ?, ?) ON CONFLICT(provider_name, provider_sub) DO UPDATE SET username = excluded.username, data = excluded.data"),
		mapping.ProviderName, mapping.ProviderSub, mapping.Username, raw,
	)
	return err
}

func (s *SQLStore) DeleteOIDCMapping(providerName, providerSub string) error {
	_, err := s.db.Exec(
		s.rebind("DELETE FROM siauth_oidc_mappings WHERE provider_name = ? AND provider_sub = ?"),
		providerName, providerSub,
	)
	return err
}

func (s *SQLStore) ListOIDCMappingsByUser(username string) ([]*ProtoOIDCUserMapping, error) {
	rows, err := s.db.Query(
		s.rebind("SELECT data FROM siauth_oidc_mappings WHERE username = ?"),
		username,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*ProtoOIDCUserMapping
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var m ProtoOIDCUserMapping
		if err := proto.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		out = append(out, &m)
	}
	return out, rows.Err()
}

func (s *SQLStore) Close() error {
	return s.db.Close()
}
