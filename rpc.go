package siauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"
)

var ErrSignUp = errors.New("sign up failed")
var ErrLogIn = errors.New("login failed")
var ErrMissingAuthCookie = errors.New("missing auth cookie")
var ErrChangePassword = errors.New("change password failed")
var ErrResetPassword = errors.New("reset password failed")

const maxRpcBodyBytes = 1 << 20 // 1 MiB

type AuthRpcServer struct {
	UnimplementedAuthServer
	Auth           *Auth
	SecureCookies  bool          // Set to true for HTTPS (production), false for HTTP (local dev)
	CookieSameSite http.SameSite // Defaults to http.SameSiteLaxMode
	AllowedOrigins []string      // Empty = same-origin only (no CORS headers)
}

func (s *AuthRpcServer) sameSite() http.SameSite {
	if s.CookieSameSite != 0 {
		return s.CookieSameSite
	}
	return http.SameSiteLaxMode
}

func (s *AuthRpcServer) setAuthCookie(w http.ResponseWriter, tokenCode string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "token",
		Value:    tokenCode,
		HttpOnly: true,
		MaxAge:   3600 * 24 * 7,
		Path:     "/",
		Secure:   s.SecureCookies,
		SameSite: s.sameSite(),
	})
}

func (s *AuthRpcServer) clearAuthCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "token",
		Value:    "",
		HttpOnly: true,
		MaxAge:   -1,
		Path:     "/",
		Secure:   s.SecureCookies,
		SameSite: s.sameSite(),
	})
}

type AuthCookie struct {
	AuthCode string
}

func GetAuthCookie(r *http.Request) (*AuthCookie, error) {
	cookie, err := r.Cookie("token")
	if err != nil {
		return nil, err
	}
	return &AuthCookie{AuthCode: cookie.Value}, nil
}

// GetBearerToken extracts the token from Authorization: Bearer <token>.
func GetBearerToken(r *http.Request) (string, error) {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return "", errors.New("missing authorization header")
	}
	const bearerPrefix = "Bearer "
	if !strings.HasPrefix(authHeader, bearerPrefix) {
		return "", errors.New("invalid authorization header format")
	}
	return authHeader[len(bearerPrefix):], nil
}

// GetAuthToken extracts token from Cookie first, falling back to Authorization Bearer header.
func GetAuthToken(r *http.Request) (string, error) {
	if cookie, err := GetAuthCookie(r); err == nil && cookie != nil {
		return cookie.AuthCode, nil
	}
	return GetBearerToken(r)
}

// ValidateAuthToken validates token from either Cookie or Authorization header.
func ValidateAuthToken(r *http.Request, auth *Auth) (*Token, error) {
	tokenCode, err := GetAuthToken(r)
	if err != nil {
		return nil, err
	}
	return auth.ValidateToken(tokenCode)
}

func GetUsernameFromAuthToken(r *http.Request, auth *Auth) (string, error) {
	token, err := ValidateAuthToken(r, auth)
	if err != nil || token == nil {
		return "", err
	}
	return token.Username, nil
}

func (server *AuthRpcServer) Status(ctx context.Context, req *StatusParams, authCode string) (*StatusResult, error) {
	token, err := server.Auth.ValidateToken(authCode)
	if err != nil || token == nil {
		return &StatusResult{IsAuthenticated: false}, nil
	}
	slog.Debug("Authenticated user", "username", token.Username)
	return &StatusResult{IsAuthenticated: true, Username: token.Username}, nil
}

func isValidUsername(username string) bool {
	if len(username) < 3 || len(username) > 20 {
		return false
	}
	for _, char := range username {
		if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '_' {
			return false
		}
	}
	return true
}

func (server *AuthRpcServer) Signup(ctx context.Context, req *SignupParams) (*SignupResult, *Token, error) {
	if !isValidUsername(req.Username) {
		return &SignupResult{Success: false}, nil, ErrInvalidUsername
	}
	token, err := server.Auth.Signup(CreateUserParams{
		Username: req.Username,
		Password: req.Password,
		Email:    req.Email,
		Name:     req.Name,
		Number:   req.Number,
	})
	if err != nil {
		return &SignupResult{Success: false}, nil, err
	}
	return &SignupResult{Success: true, Username: req.Username}, token, nil
}

func (server *AuthRpcServer) Login(ctx context.Context, req *LoginParams) (*LoginResult, *Token, error) {
	token, err := server.Auth.Login(req.Username, req.Password)
	if err != nil {
		return &LoginResult{Success: false}, nil, err
	}
	return &LoginResult{Success: true}, token, nil
}

func (server *AuthRpcServer) Logout(ctx context.Context, req *LogoutParams, authCode string) (*LogoutResult, error) {
	token, err := server.Auth.ValidateToken(authCode)
	if err != nil || token == nil {
		return &LogoutResult{Success: false}, err
	}
	if err := server.Auth.Logout(token.Code); err != nil {
		return &LogoutResult{Success: false}, err
	}
	return &LogoutResult{Success: true}, nil
}

func (server *AuthRpcServer) ChangePassword(ctx context.Context, req *ChangePasswordParams) (*ChangePasswordResult, error) {
	if err := server.Auth.ChangePassword(req.Username, req.OldPassword, req.NewPassword); err != nil {
		return &ChangePasswordResult{Success: false}, err
	}
	return &ChangePasswordResult{Success: true}, nil
}

func (server *AuthRpcServer) ResetPassword(ctx context.Context, req *ResetPasswordParams) (*ResetPasswordResult, error) {
	if req.ResetToken == "" {
		return &ResetPasswordResult{Success: false}, ErrMissingToken
	}
	if err := server.Auth.ResetPasswordWithToken(req.Username, req.ResetToken, req.NewPassword); err != nil {
		return &ResetPasswordResult{Success: false}, err
	}
	return &ResetPasswordResult{Success: true}, nil
}

func (server *AuthRpcServer) GetOIDCAuthURL(ctx context.Context, req *GetOIDCAuthURLParams) (*GetOIDCAuthURLResult, error) {
	provider, ok := server.Auth.oidcProviders[req.ProviderName]
	if !ok {
		return &GetOIDCAuthURLResult{Success: false}, fmt.Errorf("OIDC provider '%s' not configured", req.ProviderName)
	}
	state := req.State
	if state == nil {
		stateBytes := make([]byte, 32)
		if _, err := rand.Read(stateBytes); err != nil {
			return &GetOIDCAuthURLResult{Success: false}, err
		}
		s := base64.RawURLEncoding.EncodeToString(stateBytes)
		state = &s
	}
	authURL := provider.GetAuthCodeURL(*state, req.CodeChallenge)
	return &GetOIDCAuthURLResult{Success: true, AuthUrl: &authURL}, nil
}

func (server *AuthRpcServer) OIDCLogin(ctx context.Context, req *OIDCLoginParams) (*OIDCLoginResult, *Token, error) {
	provider, ok := server.Auth.oidcProviders[req.ProviderName]
	if !ok {
		return &OIDCLoginResult{Success: false}, nil, fmt.Errorf("OIDC provider '%s' not configured", req.ProviderName)
	}
	token, userInfo, err := server.Auth.LoginWithOIDC(ctx, provider, req.Code, req.CodeVerifier, req.RedirectUri)
	if err != nil {
		slog.Error("OIDC login failed", "provider", req.ProviderName, "error", err)
		return &OIDCLoginResult{Success: false}, nil, err
	}
	if token == nil {
		return &OIDCLoginResult{Success: false}, nil, errors.New("no token generated")
	}
	username := token.Username
	if userInfo != nil {
		slog.Info("OIDC login successful", "provider", req.ProviderName, "email", userInfo.Email, "username", username)
	}
	return &OIDCLoginResult{Success: true, Token: token, Username: &username}, token, nil
}

func (s *AuthRpcServer) HandleRpc(w http.ResponseWriter, r *http.Request) {
	s.onRpc(w, r, func(rpcMethod string, body []byte) ([]byte, error) {
		switch rpcMethod {
		case "Status":
			var statusParams StatusParams
			if err := proto.Unmarshal(body, &statusParams); err != nil {
				return nil, err
			}
			authCode, err := GetAuthToken(r)
			if err != nil {
				return proto.Marshal(&StatusResult{IsAuthenticated: false})
			}
			result, err := s.Status(r.Context(), &statusParams, authCode)
			if err != nil {
				return nil, err
			}
			return proto.Marshal(result)

		case "Signup":
			var signupParams SignupParams
			if err := proto.Unmarshal(body, &signupParams); err != nil {
				return nil, err
			}
			result, token, err := s.Signup(r.Context(), &signupParams)
			if err != nil {
				return nil, err
			}
			if token == nil {
				return nil, ErrSignUp
			}
			s.setAuthCookie(w, token.Code)
			return proto.Marshal(result)

		case "Login":
			var loginParams LoginParams
			if err := proto.Unmarshal(body, &loginParams); err != nil {
				return nil, err
			}
			result, token, err := s.Login(r.Context(), &loginParams)
			if err != nil {
				return nil, err
			}
			if token == nil {
				return nil, ErrLogIn
			}
			s.setAuthCookie(w, token.Code)
			return proto.Marshal(result)

		case "Logout":
			var logoutParams LogoutParams
			if err := proto.Unmarshal(body, &logoutParams); err != nil {
				return nil, err
			}
			authCode, err := GetAuthToken(r)
			if err != nil {
				return nil, err
			}
			result, err := s.Logout(r.Context(), &logoutParams, authCode)
			if err != nil {
				return nil, err
			}
			if result.Success {
				s.clearAuthCookie(w)
			}
			return proto.Marshal(result)

		case "ChangePassword":
			var changePasswordParams ChangePasswordParams
			if err := proto.Unmarshal(body, &changePasswordParams); err != nil {
				return nil, err
			}
			result, err := s.ChangePassword(r.Context(), &changePasswordParams)
			if err != nil {
				return nil, err
			}
			if result == nil {
				return nil, ErrChangePassword
			}
			return proto.Marshal(result)

		case "ResetPassword":
			var resetPasswordParams ResetPasswordParams
			if err := proto.Unmarshal(body, &resetPasswordParams); err != nil {
				return nil, err
			}
			result, err := s.ResetPassword(r.Context(), &resetPasswordParams)
			if err != nil {
				return nil, err
			}
			if result == nil {
				return nil, ErrResetPassword
			}
			return proto.Marshal(result)

		case "RequestAuthCode":
			token, err := ValidateAuthToken(r, s.Auth)
			if err != nil || token == nil {
				return nil, fmt.Errorf("unauthenticated")
			}
			var requestAuthCodeParams RequestAuthCodeParams
			if err := proto.Unmarshal(body, &requestAuthCodeParams); err != nil {
				return nil, err
			}
			authCode, err := s.Auth.GenerateAuthCode(
				token.Username,
				requestAuthCodeParams.ClientId,
				requestAuthCodeParams.RedirectUri,
				requestAuthCodeParams.CodeChallenge,
			)
			if err != nil {
				return nil, err
			}
			return proto.Marshal(&RequestAuthCodeResult{
				Success:  authCode != nil,
				AuthCode: &authCode.Code,
			})

		case "ExchangeAuthCode":
			var exchangeAuthCodeParams ExchangeAuthCodeParams
			if err := proto.Unmarshal(body, &exchangeAuthCodeParams); err != nil {
				return nil, err
			}
			token, err := s.Auth.ExchangeAuthCode(
				exchangeAuthCodeParams.AuthCode,
				exchangeAuthCodeParams.ClientId,
				exchangeAuthCodeParams.RedirectUri,
				exchangeAuthCodeParams.CodeVerifier,
			)
			if err != nil || token == nil {
				return nil, fmt.Errorf("invalid auth code")
			}
			return proto.Marshal(&ExchangeAuthCodeResult{Success: true, Token: token})

		case "GetOIDCAuthURL":
			var getAuthURLParams GetOIDCAuthURLParams
			if err := proto.Unmarshal(body, &getAuthURLParams); err != nil {
				return nil, err
			}
			result, err := s.GetOIDCAuthURL(r.Context(), &getAuthURLParams)
			if err != nil {
				return nil, err
			}
			return proto.Marshal(result)

		case "OIDCLogin":
			var oidcLoginParams OIDCLoginParams
			if err := proto.Unmarshal(body, &oidcLoginParams); err != nil {
				return nil, err
			}
			result, token, err := s.OIDCLogin(r.Context(), &oidcLoginParams)
			if err != nil {
				return nil, err
			}
			if token != nil {
				s.setAuthCookie(w, token.Code)
			}
			return proto.Marshal(result)

		default:
			return nil, errors.New("unknown RPC method: " + rpcMethod)
		}
	})
}

type RpcHandler func(rpcMethod string, body []byte) ([]byte, error)

func extractRpcMethod(r *http.Request) string {
	if m := r.Header.Get("X-Rpc-Method"); m != "" {
		return m
	}
	p := strings.Trim(r.URL.Path, "/")
	if idx := strings.LastIndexByte(p, '/'); idx != -1 {
		p = p[idx+1:]
	}
	if p == "" || p == "auth" || p == "rpc" {
		return ""
	}
	return p
}

func (s *AuthRpcServer) onRpc(w http.ResponseWriter, r *http.Request, handler RpcHandler) {
	if len(s.AllowedOrigins) > 0 {
		origin := r.Header.Get("Origin")
		if origin != "" && (slices.Contains(s.AllowedOrigins, "*") || slices.Contains(s.AllowedOrigins, origin)) {
			if len(s.AllowedOrigins) == 1 && s.AllowedOrigins[0] == "*" {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
				w.Header().Add("Vary", "Origin")
			}
		}
		w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Rpc-Method, X-Rpc-Service")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}

	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	ct := r.Header.Get("Content-Type")
	if ct != "application/x-protobuf" && !strings.HasPrefix(ct, "application/x-protobuf;") {
		http.Error(w, "Content-Type must be application/x-protobuf", http.StatusUnsupportedMediaType)
		return
	}

	if len(s.AllowedOrigins) == 0 {
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
			http.Error(w, "cross-site request blocked", http.StatusForbidden)
			return
		}
	}

	rpcMethod := extractRpcMethod(r)
	if rpcMethod == "" {
		http.Error(w, "missing RPC method", http.StatusBadRequest)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRpcBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}

	responseBytes, err := handler(rpcMethod, body)
	if err != nil {
		slog.Error("Failed to handle auth RPC", "method", rpcMethod, "error", err)
		http.Error(w, "authentication request failed", http.StatusInternalServerError)
		return
	}
	if responseBytes == nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(responseBytes)
}
