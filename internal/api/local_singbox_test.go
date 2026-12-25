package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"qingzhou/internal/sbctl"
	"qingzhou/internal/singbox"
	"qingzhou/internal/store"
)

type localManagementPanel struct{}

func (localManagementPanel) Apply([]byte) error { return nil }
func (localManagementPanel) Version(context.Context) (string, error) {
	return "sing-box version 1.14.10\nTags: with_v2ray_api", nil
}

func TestLocalSingboxSettingsAndActions(t *testing.T) {
	a, st := newUserEditAPI(t)
	ctrl := sbctl.New(st, localManagementPanel{}, nil, singbox.DefaultBaseConfig, "127.0.0.1:18080")
	a.SetSbController(ctrl)
	id, err := st.SaveSbInbound(&store.SbInbound{Type: "mixed", Tag: "preserved", ListenPort: 1080, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}

	if w := putSettings(a, `{"site_name":"partial","singbox_local_enabled":"1"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid setting accepted: %s", w.Body)
	}
	if _, err := a.mcpUpdateSettings(map[string]string{"site_name": "partial", store.SettingLocalSingboxEnabled: "yes"}); err == nil {
		t.Fatal("MCP accepted an invalid setting")
	}
	if name, _ := st.GetSetting("site_name"); name == "partial" || st.LocalSingboxEnabled() {
		t.Fatal("invalid update changed settings")
	}

	const enable = `{"singbox_local_enabled":"true"}`
	if w := putSettings(a, enable); w.Code != http.StatusOK || !st.LocalSingboxEnabled() {
		t.Fatalf("enable: %s", w.Body)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		observed, err := st.NodeSingboxAll()
		if err != nil {
			t.Fatal(err)
		}
		sync := ctrl.SyncStatuses()[store.LocalNodeID]
		if a.localVersionView(observed, nil).Version == "1.14.10" && sync.State == "ok" {
			if w := putSettings(a, enable); w.Code != http.StatusOK || ctrl.SyncStatuses()[store.LocalNodeID].Revision != sync.Revision {
				t.Fatalf("unchanged setting scheduled another deployment: %s", w.Body)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("enable did not refresh and deploy: %+v %+v", observed, sync)
		}
		time.Sleep(time.Millisecond)
	}

	if _, err := a.mcpUpdateSettings(map[string]string{store.SettingLocalSingboxEnabled: "false"}); err != nil {
		t.Fatal(err)
	}
	observed, err := st.NodeSingboxAll()
	if err != nil || observed[store.LocalNodeID] == nil {
		t.Fatalf("lost version history: %v %v", observed, err)
	}
	if v := a.localVersionView(observed, nil); v.Enabled || v.Upgradable || v.Version != "" || !v.Local {
		t.Fatalf("unmanaged machine reported as active: %+v", v)
	}
	if ib, err := st.GetSbInbound(id); err != nil || ib == nil || !ib.Enabled {
		t.Fatalf("inbound changed on opt-out: %+v %v", ib, err)
	}
	for name, handler := range map[string]http.HandlerFunc{
		"upgrade": a.handleAdminNodeSingboxUpgrade,
		"rebuild": a.handleAdminRebuildServer,
		"retry":   a.handleAdminRetryServerRebuild,
		"resync":  a.handleAdminSbResync,
	} {
		req := upgradeReq(store.LocalNodeID)
		if name == "resync" {
			req = httptest.NewRequest(http.MethodPost, "/api/admin/sb/resync", strings.NewReader(`{"server_id":0}`))
		}
		w := httptest.NewRecorder()
		handler(w, req)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), sbctl.ErrLocalSingboxDisabled.Error()) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	result, err := a.runSingboxConfigCheck(t.Context(), store.LocalNodeID)
	if err != nil || result["stage"] != "local-disabled" {
		t.Fatalf("offline check: %v %v", result, err)
	}
}

func TestPanelOnlyLocalServerAlias(t *testing.T) {
	a, st := newUserEditAPI(t)
	sid, err := st.CreateServer(store.Server{Name: "alias", Host: "127.0.0.1", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	sv, err := st.GetServer(sid)
	if err != nil {
		t.Fatal(err)
	}
	observed := map[int64]*store.NodeSingbox{sid: {Version: "1.14.10"}}
	if v := a.serverVersionView(sv, observed, nil); v.Enabled || v.Upgradable || v.Version != "" {
		t.Fatalf("local alias reported as managed: %+v", v)
	}
	if nodes, err := a.relayMeteringPreflightNodes(false, false); err != nil || len(nodes) != 0 {
		t.Fatalf("local targets in preflight: %+v %v", nodes, err)
	}
	id, err := st.SaveSbInbound(&store.SbInbound{Type: "mixed", ServerID: sid, Tag: "local-alias", ListenPort: 1080, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	a.handleAdminInboundTLSCheck(w, withURLParam(httptest.NewRequest(http.MethodPost, "/", nil), "id", strconv.FormatInt(id, 10)))
	if w.Code != http.StatusConflict {
		t.Fatalf("alias TLS check: %d %s", w.Code, w.Body)
	}
}
