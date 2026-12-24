package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"qingzhou/internal/sbctl"
)

func TestOIDCTrustedSignupMailboxReview(t *testing.T) {
	for _, mode := range []string{"closed", "code"} {
		for _, tc := range []struct {
			name   string
			email  string
			accept bool
		}{
			{"multiple_at", "alice@@example.org", false},
			{"empty_domain_label", "alice@example..org", false},
			{"leading_domain_dot", "alice@.example.org", false},
			{"domain_path", "alice@example.org/abc", false},
			{"leading_hyphen", "alice@-example.org", false},
			{"trailing_hyphen", "alice@example-.org", false},
			{"underscore", "alice@mail_test.example.org", false},
			{"long_label", "alice@" + strings.Repeat("a", 64) + ".org", false},
			{"trailing_nbsp", "alice@example.org\u00a0", false},
			{"local_unicode_space", "ali\u2003ce@example.org", false},
			{"display_name", "Alice <alice@example.org>", false},
			{"plus_address", "alice+test@example.org", true},
			{"mixed_case", "Alice@EXAMPLE.com", true},
			{"hyphen", "Alice@Mail-Host.example.org", true},
			{"international_domain", "Alice@例子.example.org", true},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				f := newOAuthFixture(t)
				f.c.Issuer = f.server.URL + "/application/o/qingzhou/"
				f.discoveryIssuer, f.tokenIssuer = f.c.Issuer, f.c.Issuer
				f.save(t)
				f.signupPolicy(t, mode, f.c.Issuer)
				f.email, f.verified = tc.email, true
				if !tc.accept {
					f.rejectLogin(t, "registration")
					f.checkCounts(t, 0, 0)
					return
				}
				user, _ := f.login(t)
				if !user.EmailVerified || !user.Email.Valid || user.Email.String != strings.ToLower(tc.email) {
					t.Fatalf("unexpected verified mailbox: %v", user.Email)
				}
				f.checkCounts(t, 1, 1)
			})
		}
	}
}

func TestOIDCTrustedSignupOptionalMailbox(t *testing.T) {
	for _, mode := range []string{"closed", "code"} {
		t.Run(mode, func(t *testing.T) {
			f := newOAuthFixture(t)
			f.signupPolicy(t, mode, f.c.Issuer)
			if err := f.st.SetSettingBool("email_verify_required", false); err != nil {
				t.Fatal(err)
			}
			f.email = "alice@example.org/abc"
			u, _ := f.login(t)
			if u.Email.Valid || u.EmailVerified || u.EmailGateExempt {
				t.Error("invalid mailbox stored or granted an exemption")
			}
			f.subject = "another-subject"
			f.email = "Alice@EXAMPLE.com"
			other, _ := f.login(t)
			if !other.EmailVerified || other.Email.String != "alice@example.com" || other.EmailGateExempt {
				t.Error("valid mailbox not normalized")
			}
			f.checkCounts(t, 2, 2)
		})
	}
}

func TestOIDCTrustedSignupRecoveryAndLocalConflict(t *testing.T) {
	f := newOAuthFixture(t)
	f.signupPolicy(t, "code", f.c.Issuer)
	f.email = "Alice@EXAMPLE.com"
	u, _ := f.login(t)
	const email = "alice@example.com"

	// Forgot always answers success for configured mail, even when no account matches.
	if err := f.st.SetSetting("smtp_host", "smtp.example.org"); err != nil {
		t.Fatal(err)
	}
	var recipients []string
	f.a.outboundMail = func(to, _, _ string) { recipients = append(recipients, to) }
	w := f.request(http.MethodPost, "/api/auth/forgot", `{"email":"alice@example.com"}`)
	if w.Code != http.StatusOK || len(recipients) != 1 || recipients[0] != email {
		t.Errorf("forgot: status %d, recipients %v", w.Code, recipients)
	}
	var tokens int
	if err := f.st.DB().QueryRow("SELECT count(*) FROM email_tokens WHERE purpose='reset' AND user_id=? AND address=?", u.ID, email).Scan(&tokens); err != nil || tokens != 1 {
		t.Errorf("reset tokens for original account: %d, %v", tokens, err)
	}

	codes, err := f.st.GenerateRegCodes(1, 1, "test", nil)
	if err != nil || len(codes) != 1 {
		t.Fatalf("invitation: %v", err)
	}
	f.a.SetSbController(sbctl.New(f.st, oauthTestApplier{}, nil, "{}", ""))
	body := fmt.Sprintf(`{"username":"local","password":"local-pass","email":%q,"code":%q}`, email, codes[0])
	w = f.request(http.MethodPost, "/api/auth/register", body)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "邮箱已被注册") {
		t.Errorf("duplicate local registration: status %d", w.Code)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			t.Error("duplicate registration issued a session")
		}
	}
	if _, ok := f.st.RegCodeRedeemable(codes[0]); !ok {
		t.Error("duplicate registration consumed the invitation")
	}
	f.checkCounts(t, 1, 1)
}
