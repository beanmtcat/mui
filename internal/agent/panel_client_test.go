package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mui/internal/shared"
)

func TestPanelObservedIPv4UsesDirectIPv4Only(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/agent/observed-ipv4" || r.Header.Get("X-Server-ID") != "server-1" ||
			r.Header.Get("Authorization") != "Bearer token" || r.Header.Get("X-Agent-Signature") == "" {
			t.Errorf("unexpected probe request: %s %s", r.Method, r.URL.Path)
		}
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err != nil || net.ParseIP(host) == nil || net.ParseIP(host).To4() == nil {
			t.Errorf("probe did not use IPv4: %q", r.RemoteAddr)
		}
		_, _ = io.WriteString(w, `{"ipv4":"205.206.186.8"}`)
	}))
	server.Listener.Close()
	server.Listener = listener
	server.Start()
	defer server.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	config := Config{URL: "http://localhost:" + port, ServerID: "server-1", Token: "token"}
	if got := panelObservedIPv4(context.Background(), config); got != "205.206.186.8" {
		t.Fatalf("panel observation: %q", got)
	}
	config.AgentProxy = &shared.SOCKS5Proxy{Host: "127.0.0.1"}
	if got := panelObservedIPv4(context.Background(), config); got != "" || calls.Load() != 1 {
		t.Fatalf("proxy configuration bypassed: %q, calls=%d", got, calls.Load())
	}
	for _, raw := range []string{"192.168.100.11", "100.72.1.9", "::1", ""} {
		if got := validPublicIPv4(raw); got != "" {
			t.Fatalf("accepted non-public IPv4 %q: %q", raw, got)
		}
	}
}

func TestObservedIPv4CacheSurvivesProbeFailure(t *testing.T) {
	const address = "205.206.186.8"
	cached := nextObservedIPv4("", address, true)
	if cached != address {
		t.Fatalf("successful probe was not cached: %q", cached)
	}
	if got := nextObservedIPv4(cached, "", true); got != address {
		t.Fatalf("failed probe discarded the last observation: %q", got)
	}
	for _, reason := range []string{"SOCKS5 configured", "auto sync disabled", "local public IPv4 found"} {
		if got := nextObservedIPv4(cached, "", false); got != "" {
			t.Fatalf("%s did not clear the observation: %q", reason, got)
		}
	}
}

// A real SOCKS handshake with a deliberately unresolvable destination proves
// remote DNS, RFC1929 authentication and the absence of a direct fallback.
func TestPanelHTTPClientSOCKS5(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "panel-reached") }))
	defer target.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var count atomic.Int32
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				b := make([]byte, 2)
				if _, e := io.ReadFull(c, b); e != nil || b[0] != 5 {
					return
				}
				methods := make([]byte, int(b[1]))
				if _, e := io.ReadFull(c, methods); e != nil {
					return
				}
				c.Write([]byte{5, 2})
				b = make([]byte, 2)
				if _, e := io.ReadFull(c, b); e != nil {
					return
				}
				u := make([]byte, int(b[1]))
				io.ReadFull(c, u)
				io.ReadFull(c, b[:1])
				pw := make([]byte, int(b[0]))
				io.ReadFull(c, pw)
				if string(u) != "entry" || string(pw) != "test-password" {
					c.Write([]byte{1, 1})
					return
				}
				c.Write([]byte{1, 0})
				h := make([]byte, 5)
				if _, e := io.ReadFull(c, h); e != nil {
					return
				}
				if h[3] != 3 {
					return
				}
				name := make([]byte, int(h[4]))
				io.ReadFull(c, name)
				port := make([]byte, 2)
				io.ReadFull(c, port)
				if string(name) != "panel.invalid" {
					return
				}
				count.Add(1)
				upstream, e := net.Dial("tcp", strings.TrimPrefix(target.URL, "http://"))
				if e != nil {
					return
				}
				defer upstream.Close()
				c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
				go io.Copy(upstream, c)
				io.Copy(c, upstream)
			}(c)
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(port)
	p := &shared.SOCKS5Proxy{Host: host, Port: n, Username: "entry", Password: "test-password"}
	client, e := panelHTTPClient(p, 3*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer client.CloseIdleConnections()
	response, e := client.Get("http://panel.invalid/report")
	if e != nil {
		t.Fatal(e)
	}
	b, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if string(b) != "panel-reached" || count.Load() != 1 {
		t.Fatal(string(b), count.Load())
	}
	p.Password = "wrong-password"
	bad, e := panelHTTPClient(p, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer bad.CloseIdleConnections()
	if _, e := bad.Get(target.URL); e == nil {
		t.Fatal("bad authentication fell back to direct")
	}
	// Direct mode ignores ambient HTTP_PROXY too, avoiding accidental loopback proxying.
	direct, e := panelHTTPClient(nil, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer direct.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(context.Background(), "GET", target.URL, nil)
	resp, e := direct.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
}

// This optional smoke test runs the exact published core in a disposable Linux
// container. It checks real authentication and subscription user counters.
func TestPanelHTTPClientSingBoxSOCKS5(t *testing.T) {
	core := os.Getenv("MUI_TEST_SOCKS_CORE")
	if core == "" {
		t.Skip("set MUI_TEST_SOCKS_CORE to test the release core")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	nodeID := "18df91c7975ff67b0585b209dad9949d2231"
	subName := "mui-" + nodeID + "-subscription"
	raw, err := shared.SingBoxConfig([]shared.ManagedNode{{Node: shared.Node{ID: nodeID, Name: "SOCKS", Protocol: "socks5", Username: "entry", Port: port, Listen: "127.0.0.1", Enabled: true}, Password: "test-password", Users: []shared.NodeUser{{SubscriptionID: "subscription", Name: subName, Password: "subscription-password"}}}}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "core.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	cmd := exec.Command(core, "run", "-c", path)
	cmd.Stdout = &logs
	cmd.Stderr = &logs
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	for i := 0; i < 100; i++ {
		c, e := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Millisecond*50)
		if e == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, strings.Repeat("response", 100)) }))
	defer target.Close()
	for _, login := range []struct {
		u, p  string
		valid bool
	}{{"entry", "test-password", true}, {subName, "subscription-password", true}, {"entry", "wrong-password", false}} {
		client, e := panelHTTPClient(&shared.SOCKS5Proxy{Host: "127.0.0.1", Port: port, Username: login.u, Password: login.p}, 3*time.Second)
		if e != nil {
			t.Fatal(e)
		}
		resp, e := client.Get(target.URL)
		if (e == nil) != login.valid {
			t.Fatalf("authentication %s expected %v, got %v", login.u, login.valid, e)
		}
		if e == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		client.CloseIdleConnections()
	}
	conn, e := statsClient()
	if e != nil {
		t.Fatal(e)
	}
	defer dropStatsClient()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var response statsResponse
	if e = conn.Invoke(ctx, "/v2ray.core.app.stats.command.StatsService/QueryStats", &statsRequest{}, &response); e != nil {
		t.Fatal(e)
	}
	snapshot := parseStatsCounters(response.Counters)
	if snapshot.Nodes[nodeID][1] == 0 || snapshot.Users[subName][1] == 0 {
		t.Fatalf("missing node/subscription counters: %#v", snapshot)
	}
}

func TestPanelHTTPClientConfiguresHTTP2AndKeepAlive(t *testing.T) {
	client, err := panelHTTPClient(nil, 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("expected nil Proxy on panel transport")
	}
	if tr.IdleConnTimeout <= 0 {
		t.Fatalf("expected positive IdleConnTimeout, got %v", tr.IdleConnTimeout)
	}
	if tr.HTTP2 == nil {
		t.Fatal("expected HTTP2Config to be configured")
	}
	if tr.HTTP2.SendPingTimeout != panelHTTP2PingAfter {
		t.Fatalf("SendPingTimeout = %v, want %v", tr.HTTP2.SendPingTimeout, panelHTTP2PingAfter)
	}
	if tr.HTTP2.PingTimeout != panelHTTP2PingWait {
		t.Fatalf("PingTimeout = %v, want %v", tr.HTTP2.PingTimeout, panelHTTP2PingWait)
	}
	if tr.HTTP2.WriteByteTimeout != panelHTTP2WriteLimit {
		t.Fatalf("WriteByteTimeout = %v, want %v", tr.HTTP2.WriteByteTimeout, panelHTTP2WriteLimit)
	}
}

func TestShouldResetPanelClient(t *testing.T) {
	bg := context.Background()
	if shouldResetPanelClient(bg, nil) {
		t.Fatal("nil error should not trigger reset")
	}
	if shouldResetPanelClient(bg, &serverStatusError{Status: http.StatusInternalServerError, Body: "boom"}) {
		t.Fatal("HTTP status response should not trigger transport reset")
	}
	if shouldResetPanelClient(bg, &serverStatusError{Status: http.StatusGone, Body: "revoked"}) {
		t.Fatal("410 Gone should not trigger transport reset")
	}
	if !shouldResetPanelClient(bg, context.DeadlineExceeded) {
		t.Fatal("deadline exceeded should trigger transport reset")
	}
	if !shouldResetPanelClient(bg, io.ErrUnexpectedEOF) {
		t.Fatal("unexpected EOF should trigger transport reset")
	}
	canceled, cancel := context.WithCancel(bg)
	cancel()
	if shouldResetPanelClient(canceled, errors.New("canceled")) {
		t.Fatal("canceled parent context should not trigger reset")
	}
}

func TestPanelClientResetRecoversFromStalledHTTP2Connection(t *testing.T) {
	releaseStall := make(chan struct{})
	defer close(releaseStall)

	var (
		mu         sync.Mutex
		stalledCon string
		hits       int
	)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		n := hits
		if n == 2 {
			stalledCon = r.RemoteAddr
		}
		isStalledConn := stalledCon != "" && r.RemoteAddr == stalledCon
		mu.Unlock()
		if isStalledConn {
			select {
			case <-releaseStall:
			case <-r.Context().Done():
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	trustServer := func(c *http.Client) {
		tr := c.Transport.(*http.Transport)
		tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	}

	client, err := panelHTTPClient(nil, 250*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { client.CloseIdleConnections() }()
	trustServer(client)

	ctx := context.Background()
	var out map[string]any
	if err := sendJSON(ctx, client, http.MethodGet, srv.URL+"/agent/job", nil, nil, &out, ""); err != nil {
		t.Fatalf("initial HTTP/2 request failed: %v", err)
	}

	// Second request hits the same HTTP/2 connection and stalls until Client.Timeout.
	err = sendJSON(ctx, client, http.MethodGet, srv.URL+"/agent/job", nil, nil, &out, "")
	if err == nil {
		t.Fatal("expected stalled request to time out")
	}
	if !shouldResetPanelClient(ctx, err) {
		t.Fatalf("expected timeout error to trigger reset, got %v", err)
	}

	// Resetting the client dials a fresh HTTP/2 connection instead of reusing the stalled one.
	client = resetPanelClient(client, nil, 250*time.Millisecond)
	trustServer(client)

	out = nil
	if err := sendJSON(ctx, client, http.MethodGet, srv.URL+"/agent/job", nil, nil, &out, ""); err != nil {
		t.Fatalf("request after client reset failed: %v", err)
	}
	if ok, _ := out["ok"].(bool); !ok {
		t.Fatalf("unexpected response after reset: %#v", out)
	}
}
