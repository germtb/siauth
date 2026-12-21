package siauth

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"google.golang.org/protobuf/proto"
)

func postAuthRpc(srv *AuthRpcServer, path string, methodHeader string, msg proto.Message) *httptest.ResponseRecorder {
	var body []byte
	if msg != nil {
		body, _ = proto.Marshal(msg)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/x-protobuf")
	if methodHeader != "" {
		req.Header.Set("X-Rpc-Method", methodHeader)
	}
	rec := httptest.NewRecorder()
	srv.HandleRpc(rec, req)
	return rec
}

func TestRpcHardeningAndPathRouting(t *testing.T) {
	root := t.TempDir()
	auth, err := InitWithRoot([32]byte{1, 2, 3}, "test_rpc", root)
	if err != nil {
		t.Fatalf("InitWithRoot: %v", err)
	}
	srv := &AuthRpcServer{Auth: auth, SecureCookies: true}

	// Path-based routing POST /rpc/auth/Signup sets HttpOnly + Secure + SameSite=Lax (not None!)
	rec := postAuthRpc(srv, "/rpc/auth/Signup", "", &SignupParams{
		Username: "alice",
		Password: "secretpassword",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("Signup status = %d, body = %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "token" {
		t.Fatalf("expected token cookie, got %v", cookies)
	}
	if cookies[0].SameSite != http.SameSiteLaxMode || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Errorf("cookie flags = SameSite:%v Secure:%v HttpOnly:%v", cookies[0].SameSite, cookies[0].Secure, cookies[0].HttpOnly)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("default CORS should be empty, got %q", got)
	}

	// ResetPassword without valid reset token MUST fail
	rec = postAuthRpc(srv, "/rpc/auth/ResetPassword", "", &ResetPasswordParams{
		Username:    "alice",
		NewPassword: "hackedpassword",
	})
	if rec.Code == http.StatusOK {
		t.Fatal("ResetPassword succeeded without reset token!")
	}
	if valid, _ := auth.ValidatePassword("alice", "secretpassword"); !valid {
		t.Fatal("alice password was overwritten without reset token!")
	}

	// ResetPassword WITH valid reset token succeeds
	resetTok, err := auth.GeneratePasswordResetToken("alice")
	if err != nil {
		t.Fatalf("GeneratePasswordResetToken: %v", err)
	}
	rec = postAuthRpc(srv, "/rpc/auth/ResetPassword", "", &ResetPasswordParams{
		Username:    "alice",
		NewPassword: "newpassword",
		ResetToken:  resetTok.Code,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("ResetPassword with token failed: %d %s", rec.Code, rec.Body.String())
	}
	if valid, _ := auth.ValidatePassword("alice", "newpassword"); !valid {
		t.Fatal("expected newpassword to be valid after reset")
	}

	// Cross-site request blocked (403) and non-protobuf Content-Type blocked (415)
	req := httptest.NewRequest(http.MethodPost, "/rpc/auth/Status", nil)
	req.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	srv.HandleRpc(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain status = %d, want 415", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/rpc/auth/Status", nil)
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	srv.HandleRpc(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("cross-site status = %d, want 403", rec.Code)
	}

	// Legacy X-Rpc-Method header routing still works
	rec = postAuthRpc(srv, "/rpc/auth", "Status", &StatusParams{})
	if rec.Code != http.StatusOK {
		t.Errorf("header Status failed: %d", rec.Code)
	}
}
