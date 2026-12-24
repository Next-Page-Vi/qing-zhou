package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"qingzhou/internal/auth"
	"qingzhou/internal/config"
	"qingzhou/internal/sbctl"
	"qingzhou/internal/store"
)

// Models the authentication-center project's RS256, nonce, S256, basic client
// authentication and userinfo contract without requiring its live database.
type oauthFixture struct {
	a                *API
	st               *store.Store
	c                oauthConfig
	server           *httptest.Server
	router           http.Handler
	discoveryIssuer  string
	tokenIssuer      string
	endpointOrigin   string
	discoveryPath    string
	nonce, challenge string
	subject, email   string
	verified         bool
	fault            string
	exchanges        int
}
type oauthRoundTripFunc func(*http.Request) (*http.Response, error)

func (f oauthRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func newOAuthFixture(t *testing.T) *oauthFixture {
	t.Helper()
	t.Setenv("QZ_OIDC_SIGNUP_ISSUER", "")
	t.Setenv("QZ_PUBLIC_BASE", "")
	a, st := newResetSubAPI(t)
	a.SetOIDCSignupIssuer(config.Load().OIDCSignupIssuer)
	st.SetSecretKey([]byte("test-at-rest-key"))
	t.Cleanup(a.Close)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &oauthFixture{a: a, st: st, router: a.Router(), subject: "center-user-1", email: "alice@example.com", verified: true}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration", "/application/o/qingzhou/.well-known/openid-configuration":
			f.discoveryPath = r.URL.Path
			ep := f.endpointOrigin
			json.NewEncoder(w).Encode(J{
				"issuer": f.discoveryIssuer, "authorization_endpoint": ep + "/oauth/authorize",
				"token_endpoint": ep + "/oauth/token", "jwks_uri": ep + "/jwks", "userinfo_endpoint": ep + "/oauth/userinfo",
				"response_types_supported": []string{"code"}, "id_token_signing_alg_values_supported": []string{"RS256"},
				"code_challenge_methods_supported": []string{"S256"},
			})
		case "/jwks":
			json.NewEncoder(w).Encode(J{"keys": []J{{"kty": "RSA", "kid": "test", "use": "sig", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
		case "/oauth/token":
			f.exchanges++
			r.ParseForm()
			id, secret, has := r.BasicAuth()
			if !has || id != f.c.ClientID || secret != f.c.ClientSecret || r.Form.Get("redirect_uri") != f.c.RedirectURL || r.Form.Get("grant_type") != "authorization_code" || oauthHash(r.Form.Get("code_verifier")) != f.challenge {
				http.Error(w, "bad exchange", 400)
				return
			}
			claims := jwt.MapClaims{"iss": f.tokenIssuer, "aud": f.c.ClientID, "sub": f.subject, "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": f.nonce, "at_hash": accessHash("access-token")}
			switch f.fault {
			case "reauth":
				claims["auth_time"] = time.Now().Unix()
			case "nonce":
				claims["nonce"] = "wrong"
			case "audience":
				claims["aud"] = "wrong"
			case "issuer":
				claims["iss"] = "https://wrong.example"
			case "expired":
				claims["exp"] = time.Now().Add(-time.Hour).Unix()
			case "at_hash":
				claims["at_hash"] = "wrong"
			}
			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			tok.Header["kid"] = "test"
			signKey := key
			if f.fault == "signature" {
				signKey, _ = rsa.GenerateKey(rand.Reader, 2048)
			}
			signed, _ := tok.SignedString(signKey)
			json.NewEncoder(w).Encode(J{"access_token": "access-token", "token_type": "Bearer", "expires_in": 600, "id_token": signed})
		case "/oauth/userinfo":
			if r.Header.Get("Authorization") != "Bearer access-token" {
				http.Error(w, "unauthorized", 401)
				return
			}
			subject := f.subject
			if f.fault == "subject" {
				subject = "different-user"
			}
			info := J{"sub": subject, "name": "Admin From Center", "role": "admin", "email": f.email, "email_verified": f.verified}
			switch f.fault {
			case "missing_email":
				delete(info, "email")
			case "missing_verified":
				delete(info, "email_verified")
			}
			json.NewEncoder(w).Encode(info)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.server.Close)
	a.sourceClient = f.server.Client()
	f.discoveryIssuer, f.tokenIssuer, f.endpointOrigin = f.server.URL, f.server.URL, f.server.URL
	f.c = oauthConfig{Enabled: true, Name: "认证中心", Issuer: f.server.URL, ClientID: "qingzhou", ClientSecret: "client-secret", RedirectURL: "https://panel.example/api/auth/oauth2/callback", AutoRegister: true}
	f.save(t)
	st.SetSetting("register_mode", "open")
	st.SetSetting("email_verify_required", "1")
	// The start request is not a TLS connection. Pin the public URL so the
	// state cookie stays Secure + __Host-, matching an HTTPS panel.
	st.SetSetting("public_base", "https://panel.example")
	return f
}
func accessHash(s string) string {
	h := oauthHash(s)
	b, _ := base64.RawURLEncoding.DecodeString(h)
	return base64.RawURLEncoding.EncodeToString(b[:16])
}
func (f *oauthFixture) save(t *testing.T) {
	t.Helper()
	b, _ := json.Marshal(f.c)
	if err := f.st.SetSetting("oauth2_config", string(b)); err != nil {
		t.Fatal(err)
	}
}
func (f *oauthFixture) request(method, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://panel.example"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, r)
	return w
}

func (f *oauthFixture) start(t *testing.T) (string, *http.Cookie) {
	t.Helper()
	w := f.request("POST", "/api/auth/oauth2/start", "{}")
	if w.Code != 200 {
		t.Fatalf("start: %d %s", w.Code, w.Body.String())
	}
	var body struct {
		Data struct {
			URL string `json:"authorization_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(body.Data.URL)
	q := u.Query()
	f.nonce = q.Get("nonce")
	f.challenge = q.Get("code_challenge")
	if q.Get("code_challenge_method") != "S256" || q.Get("scope") != "openid profile email" || q.Get("response_type") != "code" || f.nonce == "" {
		t.Fatalf("bad authorization request %s", u)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatal("unsafe state cookie")
	}
	return q.Get("state"), cookies[0]
}
func (f *oauthFixture) callback(state string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	return f.request("GET", oauthCallbackPath+"?code=single-use-code&state="+url.QueryEscape(state), "", cookies...)
}

func oauthSessionCookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			return c
		}
	}
	t.Fatal("no login cookie")
	return nil
}

func (f *oauthFixture) admin(t *testing.T) (int64, *http.Cookie) {
	t.Helper()
	hash, err := auth.HashPassword("test-password")
	if err != nil {
		t.Fatal(err)
	}
	uid, err := f.st.CreateUser(store.NewUser{Username: "operator", PasswordHash: hash, Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	w := f.request("POST", "/api/auth/login", `{"username":"operator","password":"test-password"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("local admin login: %d %s", w.Code, w.Body)
	}
	return uid, oauthSessionCookie(t, w)
}

func TestOAuthExactIssuer(t *testing.T) {
	f := newOAuthFixture(t)
	_, admin := f.admin(t)
	const path = "/api/admin/oauth2"
	issuer := f.server.URL + "/application/o/qingzhou/"
	f.discoveryIssuer, f.tokenIssuer = issuer, issuer
	f.c.Issuer = "  " + issuer + "  "
	body, err := json.Marshal(f.c)
	if err != nil {
		t.Fatal(err)
	}
	if w := f.request("PUT", path, string(body), admin); w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	w := f.request("GET", path, "", admin)
	var saved struct{ Data oauthConfig }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &saved) != nil || saved.Data.Issuer != issuer {
		t.Fatalf("issuer did not round trip: %d %s", w.Code, w.Body)
	}
	body, err = json.Marshal(saved.Data)
	if err != nil {
		t.Fatal(err)
	}
	if w = f.request("POST", path+"/test", string(body), admin); w.Code != http.StatusOK {
		t.Fatalf("discovery: %d %s", w.Code, w.Body)
	}
	if f.discoveryPath != "/application/o/qingzhou/.well-known/openid-configuration" {
		t.Fatalf("discovery path = %q", f.discoveryPath)
	}
	state, cookie := f.start(t)
	w = f.callback(state, cookie)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://panel.example/#/oauth2/callback" {
		t.Fatalf("callback: %d %s", w.Code, w.Header().Get("Location"))
	}
	claims, err := auth.Parse(f.a.secret, oauthSessionCookie(t, w).Value)
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := f.st.DB().QueryRow("SELECT issuer FROM oauth_identities WHERE user_id=? AND subject=?", claims.UserID, f.subject).Scan(&stored); err != nil || stored != issuer {
		t.Fatalf("stored issuer = %q, %v", stored, err)
	}

	withoutSlash := strings.TrimSuffix(issuer, "/")
	f.discoveryIssuer = withoutSlash
	if w = f.request("POST", path+"/test", string(body), admin); w.Code != http.StatusBadRequest {
		t.Fatalf("accepted discovery issuer without slash: %d", w.Code)
	}
	f.discoveryIssuer, f.tokenIssuer = issuer, withoutSlash
	state, cookie = f.start(t)
	if loc := f.callback(state, cookie).Header().Get("Location"); !strings.Contains(loc, "error=provider") {
		t.Fatalf("accepted token issuer without slash: %s", loc)
	}
	f.tokenIssuer = issuer
	state, cookie = f.start(t)
	f.c.Issuer = withoutSlash
	f.save(t)
	if loc := f.callback(state, cookie).Header().Get("Location"); !strings.Contains(loc, "error=state") {
		t.Fatalf("issuer change did not invalidate state: %s", loc)
	}
}

func TestOAuthLoginAndReplay(t *testing.T) {
	f := newOAuthFixture(t)
	state, cookie := f.start(t)
	w := f.callback(state, cookie)
	if w.Code != 303 || strings.Contains(w.Header().Get("Location"), "error=") {
		t.Fatalf("callback %d %s", w.Code, w.Header().Get("Location"))
	}
	login := oauthSessionCookie(t, w)
	claims, err := auth.Parse(f.a.secret, login.Value)
	if err != nil {
		t.Fatal(err)
	}
	u, err := f.st.UserByID(claims.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if u.Role != "user" || !u.EmailVerified || u.Email.String != f.email || !u.ClientUUID.Valid {
		t.Fatalf("bad provisioned user %+v", u)
	}
	mapping, _ := f.st.OAuthIdentityForUser(u.ID, f.c.Issuer)
	if mapping == nil || !mapping.Provisioned {
		t.Fatal("missing durable binding")
	}
	if !strings.Contains(f.callback(state, cookie).Header().Get("Location"), "error=state") || f.exchanges != 1 {
		t.Fatal("replayed authorization code")
	}
	f.c.AutoRegister = false
	f.save(t)
	state, cookie = f.start(t)
	w = f.callback(state, cookie)
	if strings.Contains(w.Header().Get("Location"), "error=") {
		t.Fatal("existing mapping must login when auto-registration disabled")
	}
}

// Tabs share a cookie jar. Starting or completing one login must not replace
// the browser proof for another in-flight login (issue #51).
func TestOAuthOverlappingLogins(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprint("reverse=", reverse), func(t *testing.T) {
			f := newOAuthFixture(t)
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			panel, _ := url.Parse(f.c.RedirectURL)
			type flow struct{ state, nonce, challenge string }
			var flows []flow
			for i := 0; i < 2; i++ {
				state, cookie := f.start(t)
				jar.SetCookies(panel, []*http.Cookie{cookie})
				flows = append(flows, flow{state, f.nonce, f.challenge})
			}
			if reverse {
				flows[0], flows[1] = flows[1], flows[0]
			}
			for _, flow := range flows {
				f.nonce, f.challenge = flow.nonce, flow.challenge
				w := f.callback(flow.state, jar.Cookies(panel)...)
				if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "https://panel.example/#/oauth2/callback" {
					t.Fatalf("overlapping login: %d %s", w.Code, w.Header().Get("Location"))
				}
				jar.SetCookies(panel, w.Result().Cookies())
			}
			if f.exchanges != 2 {
				t.Fatalf("exchanges = %d, want 2", f.exchanges)
			}
			for _, cookie := range jar.Cookies(panel) {
				if strings.HasPrefix(cookie.Name, oauthCookie) {
					t.Fatal("completed login left a browser proof cookie")
				}
			}
		})
	}
}

func TestOAuthStateCookieOnPlainHTTP(t *testing.T) {
	f := newOAuthFixture(t)
	if err := f.st.SetSetting("public_base", "http://panel.example"); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "http://panel.example/api/auth/oauth2/start", strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.a.handleOAuthStart(w, r)
	if w.Code != 200 {
		t.Fatalf("start: %d %s", w.Code, w.Body.String())
	}
	var body struct {
		Data struct {
			URL string `json:"authorization_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(body.Data.URL)
	q := u.Query()
	f.nonce = q.Get("nonce")
	f.challenge = q.Get("code_challenge")
	cookie := w.Result().Cookies()
	if len(cookie) != 1 || cookie[0].Secure || strings.HasPrefix(cookie[0].Name, "__Host-") {
		t.Fatalf("http panel dropped or locked the state cookie: %+v", cookie)
	}
	if !strings.HasPrefix(cookie[0].Name, oauthCookiePlain+"_") {
		t.Fatalf("cookie name %q", cookie[0].Name)
	}
	cb := f.callback(q.Get("state"), cookie[0])
	if cb.Code != http.StatusSeeOther || strings.Contains(cb.Header().Get("Location"), "error=") {
		t.Fatalf("http callback: %d %s", cb.Code, cb.Header().Get("Location"))
	}
}

func TestOAuthLegacyStateCookie(t *testing.T) {
	f := newOAuthFixture(t)
	state, cookie := f.start(t)
	// Older releases used one fixed name; an in-flight flow must survive an
	// upgrade without accepting a different browser proof or a replay.
	cookie.Name = oauthCookie
	wrong := *cookie
	wrong.Value = strings.Repeat("x", 43)
	if loc := f.callback(state, &wrong).Header().Get("Location"); !strings.Contains(loc, "error=state") {
		t.Fatalf("accepted wrong legacy proof: %s", loc)
	}
	w := f.callback(state, cookie)
	if loc := w.Header().Get("Location"); loc != "https://panel.example/#/oauth2/callback" {
		t.Fatalf("legacy callback: %s", loc)
	}
	cleared := false
	for _, c := range w.Result().Cookies() {
		if c.Name == oauthCookie && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("legacy proof cookie was not cleared")
	}
	if loc := f.callback(state, cookie).Header().Get("Location"); !strings.Contains(loc, "error=state") || f.exchanges != 1 {
		t.Fatalf("accepted legacy replay: %s", loc)
	}
}
func TestOAuthRejectsUntrustedClaims(t *testing.T) {
	for _, fault := range []string{"nonce", "audience", "issuer", "expired", "signature", "at_hash", "subject"} {
		t.Run(fault, func(t *testing.T) {
			f := newOAuthFixture(t)
			state, cookie := f.start(t)
			f.fault = fault
			w := f.callback(state, cookie)
			if !strings.Contains(w.Header().Get("Location"), "error=provider") {
				t.Fatalf("accepted %s: %s", fault, w.Header().Get("Location"))
			}
			for _, c := range w.Result().Cookies() {
				if c.Name == cookieName {
					t.Fatal("issued login on invalid claims")
				}
			}
		})
	}
}
func TestOAuthStateAndPolicy(t *testing.T) {
	for _, mode := range []string{"missing_cookie", "wrong_cookie", "other_flow_cookie", "changed_config", "closed", "code", "unverified", "email_collision", "banned"} {
		t.Run(mode, func(t *testing.T) {
			f := newOAuthFixture(t)
			if mode == "closed" || mode == "code" {
				if err := f.st.SetSetting("register_mode", mode); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "unverified" {
				f.verified = false
			}
			if mode == "email_collision" {
				_, err := f.st.CreateUser(store.NewUser{Username: "existing", Email: f.email, PasswordHash: "!unset", Role: "admin"})
				if err != nil {
					t.Fatal(err)
				}
			}
			if mode == "banned" {
				state, cookie := f.start(t)
				f.callback(state, cookie)
				f.st.DB().Exec(`UPDATE users SET status='banned'`)
			}
			state, cookie := f.start(t)
			expected := "state"
			switch mode {
			case "missing_cookie":
				cookie = &http.Cookie{Name: "other", Value: "other"}
			case "wrong_cookie":
				cookie.Value = strings.Repeat("x", 43)
			case "other_flow_cookie":
				_, cookie = f.start(t)
			case "changed_config":
				f.c.Name = "changed"
				f.save(t)
			case "closed", "code", "unverified":
				expected = "registration"
			case "email_collision":
				expected = "email_exists"
			case "banned":
				expected = "account"
			}
			w := f.callback(state, cookie)
			if !strings.Contains(w.Header().Get("Location"), "error="+expected) {
				t.Fatalf("expected %s got %s", expected, w.Header().Get("Location"))
			}
		})
	}
}
func TestOAuthConfigurationAndTransport(t *testing.T) {
	f := newOAuthFixture(t)
	w := httptest.NewRecorder()
	f.a.handleGetOAuth(w, httptest.NewRequest("GET", "/", nil))
	if strings.Contains(w.Body.String(), f.c.ClientSecret) || !strings.Contains(w.Body.String(), "***") {
		t.Fatal("secret exposed")
	}
	var raw string
	f.st.DB().QueryRow(`SELECT value FROM settings WHERE key='oauth2_config'`).Scan(&raw)
	if !strings.HasPrefix(raw, "enc:v1:") || strings.Contains(raw, f.c.ClientSecret) {
		t.Fatal("secret not encrypted")
	}
	for _, bad := range []string{"http://issuer.example", "https://issuer.example?foo=1", "https://user:pass@issuer.example"} {
		c := f.c
		c.Issuer = bad
		if c.validate() == nil {
			t.Fatal("accepted unsafe issuer")
		}
	}
	f.endpointOrigin = "https://attacker.example"
	if _, _, _, err := f.a.discoverOAuth(context.Background(), f.c); err == nil {
		t.Fatal("accepted foreign token endpoint")
	}
	f.endpointOrigin = f.server.URL
	req := httptest.NewRequest("POST", "/", strings.NewReader("{}"))
	w = httptest.NewRecorder()
	f.a.handleOAuthStart(w, req)
	if w.Code != 415 {
		t.Fatal("accepted form-compatible CSRF")
	}
	// Generic settings cannot overwrite a validated OAuth configuration.
	w = httptest.NewRecorder()
	f.a.handlePutSettings(w, httptest.NewRequest("PUT", "/", strings.NewReader(`{"oauth2_config":"attacker"}`)))
	after, _ := f.a.oauthConfig()
	if after != f.c {
		t.Fatal("generic settings overwrote OAuth")
	}
	// A stream may not hide an oversized body behind an otherwise valid prefix.
	tr := oauthTransport{base: oauthRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", (1<<20)+1)))}, nil
	}), origin: "https://issuer.example"}
	r := httptest.NewRequest("GET", "https://issuer.example/jwks", nil)
	if _, err := tr.RoundTrip(r); err == nil {
		t.Fatal("oversized response accepted")
	}
}

func TestOAuthExplicitBinding(t *testing.T) {
	for _, mode := range []string{"success", "password", "session", "already_bound"} {
		t.Run(mode, func(t *testing.T) {
			f := newOAuthFixture(t)
			hash, _ := auth.HashPassword("local-password")
			uid, err := f.st.CreateUser(store.NewUser{Username: "local", PasswordHash: hash, Role: "admin"})
			if err != nil {
				t.Fatal(err)
			}
			f.st.CreateSession(uid, "local-session", "test", "test")
			token, _ := auth.Issue(f.a.secret, uid, "admin", "local-session", time.Hour)
			pw := "local-password"
			if mode == "password" {
				pw = "incorrect"
			}
			r := httptest.NewRequest("POST", "https://panel.example/api/user/oauth2/bind", strings.NewReader(`{"password":"`+pw+`"}`))
			r.Header.Set("Content-Type", "application/json")
			ctx := context.WithValue(r.Context(), ctxUserID, uid)
			ctx = context.WithValue(ctx, ctxJti, "local-session")
			r = r.WithContext(ctx)
			w := httptest.NewRecorder()
			f.a.handleOAuthBind(w, r)
			if mode == "password" {
				if w.Code != 403 {
					t.Fatal("accepted wrong local password")
				}
				return
			}
			if w.Code != 200 {
				t.Fatalf("start bind %d %s", w.Code, w.Body.String())
			}
			var body struct {
				Data struct {
					URL string `json:"authorization_url"`
				} `json:"data"`
			}
			json.Unmarshal(w.Body.Bytes(), &body)
			u, _ := url.Parse(body.Data.URL)
			q := u.Query()
			f.nonce = q.Get("nonce")
			f.challenge = q.Get("code_challenge")
			if mode == "session" {
				token, _ = auth.Issue(f.a.secret, uid, "admin", "different-session", time.Hour)
			}
			if mode == "already_bound" {
				other, _ := f.st.CreateUser(store.NewUser{Username: "other", PasswordHash: hash, Role: "user"})
				if err = f.st.BindOAuthIdentity(context.Background(), other, f.c.Issuer, f.subject); err != nil {
					t.Fatal(err)
				}
			}
			result := f.callback(q.Get("state"), w.Result().Cookies()[0], &http.Cookie{Name: cookieName, Value: token})
			loc := result.Header().Get("Location")
			expected := "bound=1"
			if mode == "session" {
				expected = "error=session"
			}
			if mode == "already_bound" {
				expected = "error=binding"
			}
			if !strings.Contains(loc, expected) {
				t.Fatalf("expected %s got %s", expected, loc)
			}
			binding, _ := f.st.OAuthIdentityForUser(uid, f.c.Issuer)
			if mode == "success" && (binding == nil || !binding.Provisioned) {
				t.Fatal("binding missing")
			}
			if mode != "success" && binding != nil {
				t.Fatal("binding changed on failure")
			}
		})
	}
}

func TestOAuthAdminLivePermissionsAndAtomicConfig(t *testing.T) {
	f := newOAuthFixture(t)
	uid, admin := f.admin(t)
	request := func(method, body string) *httptest.ResponseRecorder {
		return f.request(method, "/api/admin/oauth2", body, admin)
	}
	if w := request("GET", ""); w.Code != 200 {
		t.Fatalf("admin denied %d", w.Code)
	}
	c := f.c
	c.ClientSecret = "***"
	c.Name = "保存测试"
	b, _ := json.Marshal(c)
	if w := request("PUT", string(b)); w.Code != 200 {
		t.Fatalf("save %d %s", w.Code, w.Body.String())
	}
	saved, _ := f.a.oauthConfig()
	if saved.ClientSecret != f.c.ClientSecret || saved.Name != c.Name {
		t.Fatal("masked secret not preserved")
	}
	c.Issuer = "http://unsafe.example"
	b, _ = json.Marshal(c)
	if w := request("PUT", string(b)); w.Code != 400 {
		t.Fatal("invalid config accepted")
	}
	after, _ := f.a.oauthConfig()
	if after != saved {
		t.Fatal("invalid config changed stored settings")
	}
	f.st.DB().Exec(`UPDATE users SET role='user' WHERE id=?`, uid)
	if w := request("GET", ""); w.Code != 403 {
		t.Fatal("demoted admin retained access")
	}
	f.st.DB().Exec(`UPDATE users SET role='admin',status='banned' WHERE id=?`, uid)
	if w := request("PUT", string(b)); w.Code != 403 {
		t.Fatal("banned admin retained access")
	}
}

func TestEmailChangeViaOAuth(t *testing.T) {
	for _, mode := range []string{"reauth", "no_auth_time", "different_subject"} {
		t.Run(mode, func(t *testing.T) {
			f := newOAuthFixture(t)
			t.Setenv("QZ_SMTP_HOST", "127.0.0.1")
			t.Setenv("QZ_SMTP_PORT", "1")
			uid, err := f.st.CreateUser(store.NewUser{Username: "external", PasswordHash: "!oauth2"})
			if err != nil {
				t.Fatal(err)
			}
			if err = f.st.BindOAuthIdentity(context.Background(), uid, f.c.Issuer, f.subject); err != nil {
				t.Fatal(err)
			}
			if err = f.st.CreateSession(uid, "current", "127.0.0.1", "test"); err != nil {
				t.Fatal(err)
			}
			token, err := auth.Issue(f.a.secret, uid, "user", "current", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("POST", "https://panel.example/api/user/email", strings.NewReader(`{"email":"new@example.test"}`))
			req.Header.Set("Content-Type", "application/json")
			req.AddCookie(&http.Cookie{Name: cookieName, Value: token})
			w := httptest.NewRecorder()
			f.a.Router().ServeHTTP(w, req)
			if w.Code != 200 {
				t.Fatalf("begin %d %s", w.Code, w.Body.String())
			}
			var reply struct {
				Data struct {
					URL string `json:"authorization_url"`
				}
			}
			if err = json.Unmarshal(w.Body.Bytes(), &reply); err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(reply.Data.URL)
			if err != nil {
				t.Fatal(err)
			}
			q := u.Query()
			if q.Get("max_age") != "0" || q.Get("prompt") != "login" {
				t.Fatal("fresh login not requested")
			}
			f.nonce, f.challenge = q.Get("nonce"), q.Get("code_challenge")
			f.fault = "reauth"
			if mode == "no_auth_time" {
				f.fault = ""
			}
			if mode == "different_subject" {
				f.subject = "another-account"
			}
			result := f.callback(q.Get("state"), w.Result().Cookies()[0], &http.Cookie{Name: cookieName, Value: token})
			var count int
			if err = f.st.DB().QueryRow("SELECT COUNT(*) FROM email_tokens WHERE purpose='rebind' AND user_id=?", uid).Scan(&count); err != nil {
				t.Fatal(err)
			}
			want := 0
			if mode == "reauth" {
				want = 1
			}
			if count != want || strings.Contains(result.Header().Get("Location"), "email_sent=1") != (want == 1) {
				t.Fatal("unexpected rebind result", mode, count, result.Header().Get("Location"))
			}
		})
	}
}

func (f *oauthFixture) signupPolicy(t *testing.T, mode, issuer string) {
	t.Helper()
	if err := f.st.SetSetting("register_mode", mode); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QZ_OIDC_SIGNUP_ISSUER", issuer)
	f.a.SetOIDCSignupIssuer(config.Load().OIDCSignupIssuer)
}

func (f *oauthFixture) login(t *testing.T) (*store.User, *http.Cookie) {
	t.Helper()
	state, cookie := f.start(t)
	w := f.callback(state, cookie)
	if loc := w.Header().Get("Location"); w.Code != http.StatusSeeOther || loc != "https://panel.example/#/oauth2/callback" {
		t.Fatalf("callback: %d %s", w.Code, loc)
	}
	session := oauthSessionCookie(t, w)
	claims, err := auth.Parse(f.a.secret, session.Value)
	if err != nil {
		t.Fatal(err)
	}
	u, err := f.st.UserByID(claims.UserID)
	if err != nil || u == nil {
		t.Fatalf("missing logged-in user: %v", err)
	}
	return u, session
}

func (f *oauthFixture) checkCounts(t *testing.T, users, bindings int) {
	t.Helper()
	var gotUsers, gotBindings int
	if err := f.st.DB().QueryRow("SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM oauth_identities)").Scan(&gotUsers, &gotBindings); err != nil {
		t.Fatal(err)
	}
	if gotUsers != users || gotBindings != bindings {
		t.Fatalf("users/bindings = %d/%d, want %d/%d", gotUsers, gotBindings, users, bindings)
	}
}

func (f *oauthFixture) rejectLogin(t *testing.T, code string) {
	t.Helper()
	state, cookie := f.start(t)
	w := f.callback(state, cookie)
	if loc := w.Header().Get("Location"); w.Code != http.StatusSeeOther || loc != "https://panel.example/#/oauth2/callback?error="+code {
		t.Fatalf("want %s, got %d %s", code, w.Code, loc)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			t.Fatal("issued a session on rejected login")
		}
	}
}

func TestOAuthTrustedSignupPolicy(t *testing.T) {
	for _, tc := range []struct {
		mode, trust string
		auto, allow bool
	}{
		{"closed", "exact", true, true}, {"code", "exact", true, true},
		{"closed", "unset", true, false}, {"code", "unset", true, false},
		{"closed", "path", true, false}, {"code", "port", true, false},
		{"closed", "slash", true, false}, {"code", "prefix", true, false},
		{"open", "unset", true, true}, {"open", "path", true, true}, {"open", "exact", true, true},
		{"open", "exact", false, false}, {"closed", "exact", false, false}, {"code", "exact", false, false},
	} {
		t.Run(fmt.Sprintf("%s/%s/auto=%t", tc.mode, tc.trust, tc.auto), func(t *testing.T) {
			f := newOAuthFixture(t)
			const path = "/application/o/qingzhou/"
			f.c.Issuer = f.server.URL + path
			f.discoveryIssuer, f.tokenIssuer = f.c.Issuer, f.c.Issuer
			f.c.AutoRegister = tc.auto
			f.save(t)
			trust := "  " + f.c.Issuer + "  "
			switch tc.trust {
			case "unset":
				trust = ""
			case "path":
				trust = f.server.URL + "/application/o/another/"
			case "port":
				trust = "https://127.0.0.1:10443" + path
			case "slash":
				trust = strings.TrimSuffix(f.c.Issuer, "/")
			case "prefix":
				trust = f.server.URL
			}
			f.signupPolicy(t, tc.mode, trust)
			if !tc.allow {
				f.rejectLogin(t, "registration")
				f.checkCounts(t, 0, 0)
				return
			}
			u, _ := f.login(t)
			f.checkCounts(t, 1, 1)
			if u.Role != "user" || u.Status != "active" || u.EmailGateExempt || !u.EmailVerified || u.Email.String != f.email {
				t.Fatal("unexpected role, status or email policy")
			}
			identity, err := f.st.OAuthIdentityForUser(u.ID, f.c.Issuer)
			if err != nil || identity == nil || !identity.Provisioned || identity.Subject != f.subject {
				t.Fatalf("missing exact binding: %v", err)
			}
		})
	}
}

func TestOAuthTrustedSignupEmail(t *testing.T) {
	for _, tc := range []struct {
		mode, input    string
		require, allow bool
	}{
		{"closed", "missing_email", true, false}, {"code", "missing_verified", true, false},
		{"closed", "unverified", true, false}, {"code", "unverified", true, false},
		{"closed", "whitespace", true, false}, {"code", "malformed", true, false},
		{"closed", "too_long", true, false}, {"open", "malformed", true, true},
		{"closed", "missing_email", false, true}, {"code", "unverified", false, true},
		{"open", "missing_verified", false, true},
	} {
		t.Run(fmt.Sprintf("%s/%s/require=%t", tc.mode, tc.input, tc.require), func(t *testing.T) {
			f := newOAuthFixture(t)
			f.signupPolicy(t, tc.mode, f.c.Issuer)
			if err := f.st.SetSettingBool("email_verify_required", tc.require); err != nil {
				t.Fatal(err)
			}
			switch tc.input {
			case "missing_email", "missing_verified":
				f.fault = tc.input
			case "unverified":
				f.verified = false
			case "whitespace":
				f.email = "  "
			case "malformed":
				f.email = "invalid"
			case "too_long":
				f.email = strings.Repeat("a", 255) + "@example.com"
			}
			if !tc.allow {
				f.rejectLogin(t, "registration")
				f.checkCounts(t, 0, 0)
				return
			}
			u, _ := f.login(t)
			if u.EmailGateExempt || (!tc.require && (u.EmailVerified || u.Email.Valid)) {
				t.Fatal("unexpected email exemption or unverified email stored")
			}
		})
	}
}

// Exercise the real local provisioning path without applying a config to a node.
type oauthTestApplier struct{}

func (oauthTestApplier) Apply([]byte) error { return nil }

func TestOAuthTrustedSignupLocalRegistration(t *testing.T) {
	for _, mode := range []string{"closed", "code", "open"} {
		t.Run(mode, func(t *testing.T) {
			f := newOAuthFixture(t)
			f.signupPolicy(t, mode, f.c.Issuer)
			codes, err := f.st.GenerateRegCodes(1, 1, "test", nil)
			if err != nil || len(codes) != 1 {
				t.Fatalf("invitation: %v", err)
			}
			f.login(t)
			if _, ok := f.st.RegCodeRedeemable(codes[0]); !ok {
				t.Fatal("OIDC signup consumed the invitation")
			}
			w := f.request("GET", "/api/config", "")
			var cfg struct {
				Data struct {
					Mode   string `json:"register_mode"`
					Open   *bool  `json:"registration_open"`
					OAuth  bool   `json:"oauth2_enabled"`
					Verify bool   `json:"email_verify_required"`
				}
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &cfg) != nil || cfg.Data.Mode != mode ||
				cfg.Data.Open == nil || *cfg.Data.Open != (mode != "closed") || !cfg.Data.OAuth || !cfg.Data.Verify ||
				strings.Contains(w.Body.String(), f.c.Issuer) {
				t.Fatalf("unexpected public config: %d %s", w.Code, w.Body)
			}
			f.a.outboundMail = func(string, string, string) {}
			f.a.SetSbController(sbctl.New(f.st, oauthTestApplier{}, nil, "{}", ""))
			const path = "/api/auth/register"
			w = f.request("POST", path, `{"username":"local","password":"local-pass","email":"local@example.com"}`)
			switch mode {
			case "closed":
				if w.Code != 403 {
					t.Fatalf("closed register: %d %s", w.Code, w.Body)
				}
				f.checkCounts(t, 1, 1)
			case "code":
				if w.Code != 400 || !strings.Contains(w.Body.String(), "注册码") {
					t.Fatalf("missing code: %d %s", w.Code, w.Body)
				}
				w = f.request("POST", path, fmt.Sprintf(`{"username":"local","password":"local-pass","code":%q}`, codes[0]))
				if _, ok := f.st.RegCodeRedeemable(codes[0]); w.Code != 200 || ok {
					t.Fatalf("valid code: %d %s", w.Code, w.Body)
				}
				f.checkCounts(t, 2, 1)
			case "open":
				if w.Code != 200 || !strings.Contains(w.Body.String(), `"need_verify":true`) {
					t.Fatalf("open register: %d %s", w.Code, w.Body)
				}
				f.checkCounts(t, 2, 1)
			}
		})
	}
}

func TestOAuthTrustedSignupHostOnly(t *testing.T) {
	f := newOAuthFixture(t)
	if err := f.st.SetSetting("register_mode", "closed"); err != nil {
		t.Fatal(err)
	}
	_, admin := f.admin(t)
	for _, key := range []string{"oidc_signup_issuer", "QZ_OIDC_SIGNUP_ISSUER"} {
		body := fmt.Sprintf(`{%q:%q}`, key, f.c.Issuer)
		if w := f.request("PUT", "/api/admin/oauth2", body, admin); w.Code != http.StatusBadRequest {
			t.Fatalf("accepted %s via OAuth JSON: %d", key, w.Code)
		}
		if w := f.request("PUT", "/api/admin/settings", body, admin); w.Code != http.StatusOK || strings.Contains(w.Body.String(), f.c.Issuer) {
			t.Fatalf("settings: %d %s", w.Code, w.Body)
		}
	}
	var n int
	if err := f.st.DB().QueryRow("SELECT count(*) FROM settings WHERE key IN ('oidc_signup_issuer','QZ_OIDC_SIGNUP_ISSUER')").Scan(&n); err != nil || n != 0 {
		t.Fatalf("persisted host-only settings: %d, %v", n, err)
	}
	// Changing the environment after startup and adding a callback parameter cannot enable signup.
	t.Setenv("QZ_OIDC_SIGNUP_ISSUER", f.c.Issuer)
	state, cookie := f.start(t)
	w := f.request("GET", oauthCallbackPath+"?code=test&state="+url.QueryEscape(state)+"&oidc_signup_issuer="+url.QueryEscape(f.c.Issuer), "", cookie)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "error=registration") {
		t.Fatalf("unexpected callback: %d %s", w.Code, loc)
	}
	f.checkCounts(t, 1, 0)
}

func TestOAuthTrustedSignupRequiresAuthorization(t *testing.T) {
	f := newOAuthFixture(t)
	f.signupPolicy(t, "closed", f.c.Issuer)
	state, cookie := f.start(t)
	w := f.request("GET", oauthCallbackPath+"?error=access_denied&state="+url.QueryEscape(state), "", cookie)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "error=denied") || f.exchanges != 0 {
		t.Fatalf("provider denial: %d %s, exchanges=%d", w.Code, loc, f.exchanges)
	}
	state, cookie = f.start(t)
	f.c.Enabled = false
	f.save(t)
	if w := f.callback(state, cookie); w.Code != http.StatusBadRequest || f.exchanges != 0 {
		t.Fatalf("disabled callback: %d, exchanges=%d", w.Code, f.exchanges)
	}
	if w := f.request("POST", "/api/auth/oauth2/start", "{}"); w.Code != http.StatusBadRequest {
		t.Fatalf("disabled start: %d", w.Code)
	}
	f.checkCounts(t, 0, 0)
}

func TestOAuthTrustedSignupExistingIdentity(t *testing.T) {
	f := newOAuthFixture(t)
	f.signupPolicy(t, "closed", f.c.Issuer)
	u, _ := f.login(t)
	f.email = "alice@@example.org"
	bound, session := f.login(t)
	if bound.ID != u.ID || bound.Email != u.Email || !bound.EmailVerified {
		t.Fatal("invalid upstream email changed the bound account")
	}
	originalSubject := f.subject
	f.subject = "another-subject"
	f.email = strings.ToUpper(u.Email.String)
	f.rejectLogin(t, "email_exists")
	f.checkCounts(t, 1, 1)

	f.a.SetOIDCSignupIssuer(nil)
	f.rejectLogin(t, "registration")
	// Check before the next same-device login replaces this session.
	if w := f.request("GET", "/api/auth/me", "", session); w.Code != http.StatusOK {
		t.Fatalf("removing signup permission invalidated an existing session: %d", w.Code)
	}
	f.subject = originalSubject
	f.verified = false
	again, _ := f.login(t)
	if again.ID != u.ID {
		t.Fatal("removing trust changed the identity")
	}
	f.c.AutoRegister = false
	f.save(t)
	again, _ = f.login(t)
	if again.ID != u.ID {
		t.Fatal("disabling signup changed the identity")
	}
	if _, err := f.st.DB().Exec("UPDATE users SET status='banned' WHERE id=?", u.ID); err != nil {
		t.Fatal(err)
	}
	f.rejectLogin(t, "account")
	f.checkCounts(t, 1, 1)
	f.admin(t)
}
