package siauth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type User struct {
	Id       int64
	Username string
	Email    *string
	Name     *string
	Number   *string
}

type Auth struct {
	pepper           [32]byte
	store            Store
	oidcProviders    map[string]*OIDCProvider
	oidcUserMappings *OIDCUserMappingStore
}

// New creates an Auth instance backed by the provided Store (e.g. NewSQLStore or NewMemoryStore).
func New(pepper [32]byte, store Store, oidcProviders ...*OIDCProvider) *Auth {
	oidcProviderMap := make(map[string]*OIDCProvider, len(oidcProviders))
	for _, provider := range oidcProviders {
		oidcProviderMap[provider.Name] = provider
	}
	return &Auth{
		pepper:           pepper,
		store:            store,
		oidcProviders:    oidcProviderMap,
		oidcUserMappings: NewOIDCUserMappingStore(store),
	}
}

// Close closes the underlying Store.
func (auth *Auth) Close() error {
	return auth.store.Close()
}

func (auth *Auth) applyPepper(password string) []byte {
	mac := hmac.New(sha256.New, auth.pepper[:])
	mac.Write([]byte(password))
	return mac.Sum(nil)
}

func (auth *Auth) HashPassword(password string) ([]byte, error) {
	return bcrypt.GenerateFromPassword(auth.applyPepper(password), bcrypt.DefaultCost)
}

type CreateUserParams struct {
	Username string
	Password string
	Email    *string
	Name     *string
	Number   *string
}

var ErrUserExists = errors.New("user already exists")

func (auth *Auth) UserExists(username string) (bool, error) {
	user, err := auth.store.GetUser(username)
	if err != nil {
		return false, err
	}
	return user != nil, nil
}

func validateUsername(username string) bool {
	if len(username) < 3 || len(username) > 30 {
		return false
	}
	for _, char := range username {
		if !(char >= 'a' && char <= 'z') &&
			!(char >= 'A' && char <= 'Z') &&
			!(char >= '0' && char <= '9') &&
			char != '_' {
			return false
		}
	}
	return true
}

var ErrInvalidUsername = errors.New("invalid username")

func (auth *Auth) CreateUser(params CreateUserParams) error {
	if !validateUsername(params.Username) {
		return ErrInvalidUsername
	}
	existing, err := auth.store.GetUser(params.Username)
	if err != nil {
		return err
	}
	if existing != nil {
		return ErrUserExists
	}

	hash, err := auth.HashPassword(params.Password)
	if err != nil {
		return err
	}

	return auth.store.PutUser(&ProtoUser{
		Username:     params.Username,
		PasswordHash: hash,
		Name:         params.Name,
		Email:        params.Email,
		Number:       params.Number,
	})
}

var ErrMissingToken = errors.New("missing token")
var ErrExpiredToken = errors.New("expired token")

func (auth *Auth) ValidateToken(authCode string) (*Token, error) {
	token, err := auth.store.GetToken(authCode)
	if err != nil {
		return nil, err
	}
	if token == nil {
		return nil, ErrMissingToken
	}

	now := time.Now().UnixMilli()
	if now > token.Expiry {
		_ = auth.store.DeleteToken(authCode)
		return nil, ErrExpiredToken
	}

	// Refresh sliding expiry on valid use
	token.Expiry = time.Now().Add(24 * time.Hour).UnixMilli()
	if err := auth.store.PutToken(token.Code, token); err != nil {
		slog.Warn("Failed to refresh token", "error", err)
	}
	return token, nil
}

var ErrInvalidToken = errors.New("invalid token")

func (auth *Auth) RevokeToken(authCode string) error {
	token, err := auth.ValidateToken(authCode)
	if err != nil {
		return err
	}
	if token == nil {
		return ErrInvalidToken
	}
	return auth.store.DeleteToken(token.Code)
}

func (auth *Auth) RegenerateToken(authCode string) (*Token, error) {
	token, err := auth.ValidateToken(authCode)
	if err != nil {
		return nil, err
	}
	if err := auth.store.DeleteToken(authCode); err != nil {
		return nil, err
	}
	return auth.GenerateToken(token.Username)
}

func (auth *Auth) GenerateAuthCode(username, clientID, redirectURI string, codeChallenge *string) (*AuthCode, error) {
	code, err := generateRandomToken()
	if err != nil {
		return nil, err
	}
	authCode := &AuthCode{
		Code:          code,
		ClientId:      clientID,
		Username:      username,
		RedirectUri:   redirectURI,
		CodeChallenge: codeChallenge,
		Expiry:        time.Now().Add(5 * time.Minute).UnixMilli(),
		Used:          false,
	}
	if err := auth.store.PutAuthCode(authCode); err != nil {
		return nil, err
	}
	return authCode, nil
}

var ErrUserNotFound = errors.New("user not found")
var ErrInvalidCredentials = errors.New("invalid credentials")

func (auth *Auth) ValidatePassword(username, password string) (bool, error) {
	user, err := auth.store.GetUser(username)
	if err != nil {
		return false, err
	}
	if user == nil {
		return false, ErrUserNotFound
	}
	if err := bcrypt.CompareHashAndPassword(user.PasswordHash, auth.applyPepper(password)); err != nil {
		if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
			return false, ErrInvalidCredentials
		}
		return false, err
	}
	return true, nil
}

func (auth *Auth) GenerateToken(username string) (*Token, error) {
	user, err := auth.store.GetUser(username)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	code, err := generateRandomToken()
	if err != nil {
		return nil, err
	}

	token := &Token{
		Code:     code,
		Username: username,
		Expiry:   time.Now().Add(24 * time.Hour).UnixMilli(),
	}
	if err := auth.store.PutToken(token.Code, token); err != nil {
		return nil, err
	}
	return token, nil
}

func generateRandomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (auth *Auth) DeleteUser(username string) error {
	if err := auth.store.DeleteUser(username); err != nil {
		return err
	}
	return auth.store.DeleteUserTokens(username)
}

func (auth *Auth) ChangePassword(username, oldPassword, newPassword string) error {
	valid, err := auth.ValidatePassword(username, oldPassword)
	if err != nil {
		return err
	}
	if !valid {
		return ErrInvalidCredentials
	}
	return auth.ResetPassword(username, newPassword)
}

func (auth *Auth) GeneratePasswordResetToken(username string) (*Token, error) {
	user, err := auth.store.GetUser(username)
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, ErrUserNotFound
	}

	code, err := generateRandomToken()
	if err != nil {
		return nil, err
	}
	token := &Token{
		Code:     code,
		Username: username,
		Expiry:   time.Now().Add(15 * time.Minute).UnixMilli(),
	}
	if err := auth.store.PutToken(username+"-reset", token); err != nil {
		return nil, err
	}
	return token, nil
}

func (auth *Auth) ResetPasswordWithToken(username, tokenValue, newPassword string) error {
	resetKey := username + "-reset"
	storedToken, err := auth.store.GetToken(resetKey)
	if err != nil {
		return err
	}
	if storedToken == nil {
		return ErrMissingToken
	}
	if !hmac.Equal([]byte(storedToken.Code), []byte(tokenValue)) {
		return ErrInvalidToken
	}
	if time.Now().UnixMilli() > storedToken.Expiry {
		return ErrExpiredToken
	}
	if err := auth.ResetPassword(username, newPassword); err != nil {
		return err
	}
	_ = auth.store.DeleteToken(resetKey)
	return nil
}

func (auth *Auth) ResetPassword(username, newPassword string) error {
	hash, err := auth.HashPassword(newPassword)
	if err != nil {
		return err
	}
	protoUser, err := auth.store.GetUser(username)
	if err != nil {
		return err
	}
	if protoUser == nil {
		return ErrUserNotFound
	}

	protoUser.PasswordHash = hash
	if err := auth.store.PutUser(protoUser); err != nil {
		return err
	}
	_ = auth.store.DeleteUserTokens(username)
	return nil
}

func validatePKCE(codeVerifier *string, codeChallenge string) bool {
	hash := sha256.Sum256([]byte(*codeVerifier))
	computed := base64.RawURLEncoding.EncodeToString(hash[:])
	return hmac.Equal([]byte(computed), []byte(codeChallenge))
}

/////////////////////
// High level APIs //
/////////////////////

func (auth *Auth) Signup(params CreateUserParams) (*Token, error) {
	if err := auth.CreateUser(params); err != nil {
		return nil, err
	}
	return auth.GenerateToken(params.Username)
}

func (auth *Auth) Login(username, password string) (*Token, error) {
	valid, err := auth.ValidatePassword(username, password)
	if err != nil {
		return nil, err
	}
	if !valid {
		return nil, ErrInvalidCredentials
	}
	return auth.GenerateToken(username)
}

func (auth *Auth) Logout(tokenCode string) error {
	return auth.RevokeToken(tokenCode)
}

func (auth *Auth) ChangePasswordAndGenerateToken(username, oldPassword, newPassword string) (*Token, error) {
	if err := auth.ChangePassword(username, oldPassword, newPassword); err != nil {
		return nil, err
	}
	return auth.GenerateToken(username)
}

func (auth *Auth) ResetPasswordAndGenerateToken(username, newPassword string) (*Token, error) {
	if err := auth.ResetPassword(username, newPassword); err != nil {
		return nil, err
	}
	return auth.GenerateToken(username)
}

func (auth *Auth) GetTokensByUsername(username string) ([]*Token, error) {
	return auth.store.ListUserTokens(username)
}

func (auth *Auth) ExchangeAuthCode(code, clientID, redirectURI string, codeVerifier *string) (*Token, error) {
	authCode, err := auth.store.GetAuthCode(code)
	if err != nil {
		return nil, err
	}
	if authCode == nil {
		return nil, ErrMissingToken
	}
	if authCode.Used {
		return nil, errors.New("code already used")
	}
	if time.Now().UnixMilli() > authCode.Expiry {
		_ = auth.store.DeleteAuthCode(code)
		return nil, ErrExpiredToken
	}
	if authCode.ClientId != clientID || authCode.RedirectUri != redirectURI {
		return nil, errors.New("invalid_client_or_redirect")
	}
	if authCode.CodeChallenge != nil {
		if codeVerifier == nil {
			return nil, errors.New("missing PKCE verifier")
		}
		if !validatePKCE(codeVerifier, *authCode.CodeChallenge) {
			return nil, errors.New("invalid_pkce")
		}
	}

	_ = auth.store.DeleteAuthCode(code)
	return auth.GenerateToken(authCode.Username)
}

// LoginWithOIDC performs OIDC login with JIT user provisioning and returns a session token.
func (auth *Auth) LoginWithOIDC(ctx context.Context, provider *OIDCProvider, code string, codeVerifier, redirectURI *string) (*Token, *OIDCUserInfo, error) {
	userInfo, err := provider.ExchangeCode(ctx, code, codeVerifier, redirectURI)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to exchange OIDC code: %w", err)
	}
	if !userInfo.EmailVerified && userInfo.Email != "" {
		slog.Warn("OIDC login with unverified email", "provider", provider.Name, "email", userInfo.Email)
	}

	username, err := auth.oidcUserMappings.GetUsername(provider.Name, userInfo.Sub)
	if err != nil && !errors.Is(err, ErrOIDCMappingNotFound) {
		return nil, nil, err
	}

	if username == "" {
		username = generateUsernameFromEmail(userInfo.Email)
		randomPassword := generateRandomPassword()
		err := auth.CreateUser(CreateUserParams{
			Username: username,
			Password: randomPassword,
			Email:    &userInfo.Email,
			Name:     &userInfo.Name,
		})
		if errors.Is(err, ErrUserExists) {
			for i := 1; i < 100; i++ {
				username = fmt.Sprintf("%s%d", generateUsernameFromEmail(userInfo.Email), i)
				err = auth.CreateUser(CreateUserParams{
					Username: username,
					Password: randomPassword,
					Email:    &userInfo.Email,
					Name:     &userInfo.Name,
				})
				if err == nil {
					break
				}
			}
		}
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create user: %w", err)
		}
		slog.Info("Created user via OIDC JIT provisioning", "provider", provider.Name, "username", username, "email", userInfo.Email)
		if err := auth.oidcUserMappings.LinkIdentity(provider.Name, userInfo.Sub, username); err != nil {
			return nil, nil, fmt.Errorf("failed to link OIDC identity: %w", err)
		}
	}

	token, err := auth.GenerateToken(username)
	if err != nil {
		return nil, nil, err
	}
	return token, userInfo, nil
}

func generateUsernameFromEmail(email string) string {
	parts := strings.Split(email, "@")
	if len(parts) == 0 {
		return "user_" + generateRandomString(8)
	}
	username := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			return r
		}
		return '_'
	}, strings.ToLower(parts[0]))

	if len(username) < 3 {
		username = username + "_user"
	}
	if len(username) > 20 {
		username = username[:20]
	}
	return username
}

func generateRandomPassword() string {
	b := make([]byte, 32)
	_ = secureRandom(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func generateRandomString(length int) string {
	b := make([]byte, length)
	_ = secureRandom(b)
	return base64.RawURLEncoding.EncodeToString(b)[:length]
}

func secureRandom(b []byte) error {
	_, err := rand.Read(b)
	return err
}
