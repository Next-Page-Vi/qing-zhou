package sbctl

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"qingzhou/internal/sbstats"
	"qingzhou/internal/sshctl"
	"qingzhou/internal/store"
)

type localStatsSpy struct{ calls int }

func (s *localStatsSpy) QueryUserTraffic(context.Context) (map[string]*sbstats.Traffic, error) {
	s.calls++
	return map[string]*sbstats.Traffic{}, nil
}

func TestPanelOnlyRunAndManualOperations(t *testing.T) {
	c, st, _, _ := snapshotController(t)
	panel, stats := &visionPanel{disk: fixedVisionVersion()}, &localStatsSpy{}
	c.mgr, c.stats = panel, stats
	if _, err := st.SaveSbInbound(&store.SbInbound{Type: "mixed", Tag: "retained", ListenPort: 1080, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	passes := 0
	c.Run(ctx, func() (time.Duration, time.Duration) {
		passes++
		if passes == 3 {
			cancel()
		}
		return time.Millisecond, time.Millisecond
	}, func(err error) { t.Errorf("run: %v", err) })
	c.RefreshVersions()
	c.ScheduleRebuild()
	waitDrained(t, c)
	for _, err := range []error{c.RebuildServer(store.LocalNodeID), c.ScheduleRebuildServer(store.LocalNodeID)} {
		if !errors.Is(err, ErrLocalSingboxDisabled) {
			t.Fatalf("local rebuild: %v", err)
		}
	}
	if _, err := c.ScheduleSingleServerRetry(store.LocalNodeID); !errors.Is(err, ErrLocalSingboxDisabled) {
		t.Fatalf("local retry: %v", err)
	}
	if passes < 3 || panel.applies != 0 || panel.versions != 0 || stats.calls != 0 {
		t.Fatalf("passes=%d panel=%+v stats=%d", passes, panel, stats.calls)
	}
	if _, ok := c.SyncStatuses()[store.LocalNodeID]; ok {
		t.Fatal("created a local sync result")
	}
	var n int
	if err := st.DB().QueryRow(`SELECT (SELECT COUNT(*) FROM node_singbox) + (SELECT COUNT(*) FROM traffic_metering_state) + (SELECT COUNT(*) FROM traffic_polls)`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("unexpected local observations: %d, %v", n, err)
	}
	if err := st.SetSettingBool(cumulativeMeteringSetting, false); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSettingBool(store.SettingLocalSingboxEnabled, true); err != nil {
		t.Fatal(err)
	}
	c.StartLocalManagement()
	waitDrained(t, c)
	// Version probing is asynchronous and independent of the scheduler.
	deadline := time.Now().Add(3 * time.Second)
	for {
		observed, err := st.NodeSingboxAll()
		if err != nil {
			t.Fatal(err)
		}
		if observed[store.LocalNodeID] != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("opt-in did not immediately refresh local version")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := c.CollectStats(t.Context()); err != nil {
		t.Fatal(err)
	}
	if panel.applies != 1 || stats.calls != 1 || c.status(store.LocalNodeID).State != "ok" {
		t.Fatalf("opt-in: applies=%d stats=%d status=%v", panel.applies, stats.calls, c.SyncStatuses())
	}
	if err := st.SetSettingBool(store.SettingLocalSingboxEnabled, false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CollectStats(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := c.Rebuild(); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.SyncStatuses()[store.LocalNodeID]; ok || panel.applies != 1 || stats.calls != 1 {
		t.Fatalf("opt-out: applies=%d stats=%d status=%v", panel.applies, stats.calls, c.SyncStatuses())
	}
}

// Serve one real gRPC QueryStats frame over a stand-in SSH tunnel.
type meteredRemote struct{ rolloutRemote }

func (*meteredRemote) DialTunnel(_ context.Context, _ *sshctl.ServerConfig, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	go new(http2.Server).ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const name = "user>>>qz_snapshot>>>traffic>>>downlink"
		frame := append([]byte{0, 0, 0, 0, byte(len(name) + 6), 10, byte(len(name) + 4), 10, byte(len(name))}, name...)
		_, _ = w.Write(append(frame, 16, 42))
	})})
	return client, nil
}

func TestPanelOnlyKeepsRemoteDeployAndQuota(t *testing.T) {
	c, st, uid, _ := snapshotController(t)
	if err := st.SetSettingBool(cumulativeMeteringSetting, false); err != nil {
		t.Fatal(err)
	}
	remote := &meteredRemote{rolloutRemote{configs: map[int64][]byte{}, calls: map[int64]int{}, restarts: map[int64]int{}}}
	c.remoteMgr = remote
	id, err := st.CreateServer(store.Server{Name: "remote", Host: "192.0.2.15", Enabled: true, V2rayListen: "127.0.0.1:18080"})
	if err != nil {
		t.Fatal(err)
	}
	alias, err := st.CreateServer(store.Server{Name: "alias", Host: "127.0.0.1", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Rebuild(); err != nil {
		t.Fatal(err)
	}
	c.RefreshVersions()
	if _, err := c.CollectStats(t.Context()); err != nil {
		t.Fatal(err)
	}
	observed, err := st.NodeSingboxAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(observed) != 1 || observed[id] == nil || remote.calls[id] != 1 || len(remote.calls) != 1 || snapshotUsed(t, st, uid) != 42 {
		t.Fatalf("observations=%v calls=%v used=%d", observed, remote.calls, snapshotUsed(t, st, uid))
	}
	for _, err := range []error{c.RebuildServer(alias), c.ScheduleRebuildServer(alias)} {
		if !errors.Is(err, ErrLocalSingboxDisabled) {
			t.Fatalf("alias: %v", err)
		}
	}
	if _, err := c.ScheduleSingleServerRetry(alias); !errors.Is(err, ErrLocalSingboxDisabled) {
		t.Fatalf("alias retry: %v", err)
	}
}

type unmanagedVisionStore struct{ *visionStore }

func (unmanagedVisionStore) LocalSingboxEnabled() bool { return false }

func TestPanelOnlyHoldsDependentCoreWithoutProbingLocal(t *testing.T) {
	c, st, panel, rm := visionFixture(0, 1, 2)
	st.dependencies = map[int64][]int64{0: {0, 1}, 1: {0, 1}, 2: {2}}
	c.st = unmanagedVisionStore{st}
	if err := c.Rebuild(); !errors.Is(err, ErrLocalSingboxDisabled) {
		t.Fatalf("dependency error: %v", err)
	}
	if panel.applies+panel.versions+panel.inspections != 0 || rm.calls[1] != 0 || rm.calls[2] != 1 {
		t.Fatalf("local=%+v remote=%v", panel, rm.calls)
	}
}
