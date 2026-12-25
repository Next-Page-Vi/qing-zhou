package store

import (
	"testing"

	"qingzhou/internal/config"
)

func TestSeedLocalSingboxOnlyOnce(t *testing.T) {
	for _, tc := range []struct {
		name    string
		inbound *SbInbound
		want    bool
	}{
		{"new", nil, false},
		{"old local", &SbInbound{Enabled: true}, true},
		{"old disabled", &SbInbound{Enabled: false}, false},
		{"old remote", &SbInbound{ServerID: 7, Enabled: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newInboundStore(t)
			if tc.inbound != nil {
				tc.inbound.Type, tc.inbound.Tag, tc.inbound.ListenPort = "mixed", "old", 1080
				if _, err := st.SaveSbInbound(tc.inbound); err != nil {
					t.Fatal(err)
				}
			}
			cfg := &config.Config{AdminUsername: "fixture"}
			if _, err := st.Seed(cfg); err != nil {
				t.Fatal(err)
			}
			if got := st.LocalSingboxEnabled(); got != tc.want {
				t.Fatalf("first boot enabled=%v, want %v", got, tc.want)
			}
			if tc.inbound == nil {
				if _, err := st.SaveSbInbound(&SbInbound{Type: "mixed", Tag: "later", ListenPort: 1080, Enabled: true}); err != nil {
					t.Fatal(err)
				}
			} else if err := st.SetSettingBool(SettingLocalSingboxEnabled, !tc.want); err != nil {
				t.Fatal(err)
			}
			before := st.LocalSingboxEnabled()
			if _, err := st.Seed(cfg); err != nil {
				t.Fatal(err)
			}
			if st.LocalSingboxEnabled() != before {
				t.Fatal("restart overwrote local management setting")
			}
		})
	}
}
