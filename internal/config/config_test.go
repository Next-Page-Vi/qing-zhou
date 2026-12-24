package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOIDCSignupIssuer(t *testing.T) {
	const key = "QZ_OIDC_SIGNUP_ISSUER"
	const issuer = "https://sso.example.com:10443/application/o/qingzhou/"
	t.Setenv(key, "")
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
	if got := Load().OIDCSignupIssuer; got != nil || got.Matches(issuer) {
		t.Fatal("enabled without a host policy")
	}
	for _, raw := range []string{
		"", " \n\t", "sso.example.com", "http://sso.example.com", "https://", "https://user@sso.example.com",
		"https://*.example.com", issuer + "*", issuer + "?a=b", issuer + "#", issuer + "a b",
		issuer + "," + issuer, issuer + ";" + issuer, issuer + "\n" + issuer, issuer + " " + issuer,
		"https://sso.example.com:", "https://sso.example.com:0", "https://sso.example.com:65536",
		"https://sso.example.com:abc", issuer + strings.Repeat("a", 2048),
	} {
		t.Setenv(key, raw)
		if Load().OIDCSignupIssuer != nil {
			t.Errorf("accepted invalid issuer %q", raw)
		}
	}
	t.Setenv(key, " \t"+issuer+"\n")
	got := Load().OIDCSignupIssuer
	t.Setenv(key, "https://other.example.com")
	if !got.Matches(issuer) {
		t.Fatal("issuer was normalized or reloaded after startup")
	}
	for _, different := range []string{
		strings.TrimSuffix(issuer, "/"), issuer + "child", strings.ToUpper(issuer),
		"https://sso.example.com:10443", "https://sso.example.com/application/o/qingzhou/",
	} {
		if got.Matches(different) {
			t.Errorf("matched %q", different)
		}
	}
}

// The listen default decides whether a panel installed with no QZ_LISTEN is
// reachable at all. It is pinned here because it is a deliberate choice rather
// than an incidental value: loopback made "装好了却打不开" the standard first
// experience, and flipping it back would do so again silently.
//
// install.sh keeps the other half of the bargain — on upgrade it writes the old
// loopback value into a config that never set one, so this default only ever
// applies to a fresh install.
func TestListenDefaultIsReachable(t *testing.T) {
	t.Setenv("QZ_LISTEN", "")
	if got := Load().ListenAddr; got != "0.0.0.0:8081" {
		t.Fatalf("default listen = %q, want 0.0.0.0:8081", got)
	}
}

func TestListenEnvWins(t *testing.T) {
	t.Setenv("QZ_LISTEN", "127.0.0.1:9999")
	if got := Load().ListenAddr; got != "127.0.0.1:9999" {
		t.Fatalf("listen = %q, want the value from the environment", got)
	}
}

func TestResolveSecretKeyGeneratesFileWhenUnset(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("QZ_SECRET_KEY", "")
	first, err := ResolveSecretKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first.Info == "" || first.GeneratedFile == "" || len(first.Value) != 64 {
		t.Fatalf("generated key = %+v", first)
	}
	info, err := os.Stat(first.GeneratedFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 0600", info.Mode().Perm())
	}
	second, err := ResolveSecretKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second.Value != first.Value || second.GeneratedFile != "" || second.Info != "" {
		t.Fatalf("second resolve = %+v, want the same file without generating again", second)
	}
}

func TestResolveSecretKeyEnvBeatsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, SecretKeyFileName)
	if err := os.WriteFile(path, []byte("file-key-not-used"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QZ_SECRET_KEY", "explicit-env-key")
	got, err := ResolveSecretKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.Value != "explicit-env-key" || got.GeneratedFile != "" {
		t.Fatalf("explicit env lost: %+v", got)
	}
}

func TestResolveSecretKeyRotatesPublicExample(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("QZ_SECRET_KEY", "  "+LegacyComposeKey+"  ")
	got, err := ResolveSecretKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got.Value == "" || got.Value == LegacyComposeKey || got.Warning == "" || got.GeneratedFile == "" {
		t.Fatalf("example key was not rotated: %+v", got)
	}
	t.Setenv("QZ_SECRET_KEY", LegacyComposeKey)
	again, err := ResolveSecretKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.Value != got.Value || again.GeneratedFile != "" {
		t.Fatalf("rotated key was not reused: %+v", again)
	}
}
