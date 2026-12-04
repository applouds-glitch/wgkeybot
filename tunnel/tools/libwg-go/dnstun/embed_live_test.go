package dnstun

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptrace"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/android/dnstun/config"
	"golang.zx2c4.com/wireguard/android/dnstun/logger"
)

// The live tests raise a real tunnel. They run only with DNSTUN_LIVE naming a
// file of key=value lines (domains, key, method, resolvers, forward, log,
// max_download_mtu, url, token, app_version), kept off the repository because it holds the server's
// key and possibly a config token. On the phone: build with
// GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go test -c, push, run as shell.
func liveConfig(t *testing.T) (Config, map[string]string) {
	t.Helper()
	path := os.Getenv("DNSTUN_LIVE")
	if path == "" {
		t.Skip("DNSTUN_LIVE not set")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	kv := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	// The client stamps its lines to the second; the phases of a session that
	// should come up in a few seconds need milliseconds.
	logger.ConsoleWriter = stampWriter{os.Stderr}
	t.Cleanup(func() { logger.ConsoleWriter = nil })
	// tune=rto=0.4,dup=3,... tries upstream settings (see liveTune).
	if tune := kv["tune"]; tune != "" {
		tuneForTest = func(cfg *config.ClientConfig) { liveTune(t, cfg, tune) }
		t.Cleanup(func() { tuneForTest = nil })
	}
	method, _ := strconv.Atoi(kv["method"])
	mtu, _ := strconv.Atoi(kv["max_download_mtu"])
	return Config{
		MaxDownloadMTU: mtu,
		Domains:        strings.Split(kv["domains"], ","),
		EncryptionKey:  kv["key"],
		EncMethod:      method,
		Resolvers:      strings.Split(kv["resolvers"], ","),
		Forward:        kv["forward"] == "true",
		LogLevel:       kv["log"],
		TicketFile:     kv["ticket_file"],
		Transport:      kv["transport"],
	}, kv
}

func liveTune(t *testing.T, cfg *config.ClientConfig, spec string) {
	for _, item := range strings.Split(spec, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(item), "=")
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			t.Fatalf("tune %q: %v", item, err)
		}
		switch k {
		case "rto":
			cfg.ARQInitialRTOSeconds = f
		case "maxrto":
			cfg.ARQMaxRTOSeconds = f
		case "crto":
			cfg.ARQControlInitialRTOSeconds = f
		case "cmaxrto":
			cfg.ARQControlMaxRTOSeconds = f
		case "nack":
			cfg.ARQDataNackInitialDelaySeconds = f
		case "nackrep":
			cfg.ARQDataNackRepeatSeconds = f
		case "dup":
			cfg.PacketDuplicationCount = int(f)
		case "setupdup":
			cfg.SetupPacketDuplicationCount = int(f)
		case "ping":
			cfg.PingAggressiveIntervalSeconds = f
		case "lazy":
			cfg.PingLazyIntervalSeconds = f
		case "balance":
			cfg.ResolverBalancingStrategy = int(f)
		case "mtutimeout":
			cfg.MTUTestTimeout = f
		case "mturetries":
			cfg.MTUTestRetries = int(f)
		case "recheck":
			cfg.RecheckInactiveServersEnabled = f != 0
		default:
			t.Fatalf("tune: unknown %q", k)
		}
	}
	t.Logf("tune: %s", spec)
}

type stampWriter struct{ w io.Writer }

func (s stampWriter) Write(p []byte) (int, error) {
	ts := time.Now().Format("15:04:05.000 ")
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if i := strings.Index(line, "] ["); i >= 0 {
			line = line[i+2:]
		}
		io.WriteString(s.w, ts+line+"\n")
	}
	return len(p), nil
}

// traced logs the phases of each request made with the returned context.
func traced(t *testing.T, ctx context.Context, what string) context.Context {
	start := time.Now()
	mark := func(phase string) {
		t.Logf("%s %s: %s +%s", time.Now().Format("15:04:05.000"), what, phase,
			time.Since(start).Round(time.Millisecond))
	}
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn:           func(string) { mark("get conn") },
		GotConn:           func(i httptrace.GotConnInfo) { mark(fmt.Sprintf("got conn (reused %v)", i.Reused)) },
		ConnectStart:      func(string, string) { mark("connect start") },
		ConnectDone:       func(string, string, error) { mark("connect done") },
		TLSHandshakeStart: func() { mark("tls start") },
		TLSHandshakeDone: func(st tls.ConnectionState, _ error) {
			mark(fmt.Sprintf("tls done (resumed %v)", st.DidResume))
		},
		WroteRequest:         func(httptrace.WroteRequestInfo) { mark("wrote request") },
		GotFirstResponseByte: func() { mark("first response byte") },
	})
}

// TestLiveFetch makes two plain HTTP requests through one session.
func TestLiveFetch(t *testing.T) {
	c, kv := liveConfig(t)
	target := kv["url"]
	if target == "" {
		target = "http://example.com/"
	}

	start := time.Now()
	h, err := Start(c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		h.Stop()
		select {
		case <-h.Done():
		default:
			t.Error("client still running after Stop")
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := h.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	t.Logf("session up in %s", time.Since(start).Round(100*time.Millisecond))

	for i := 0; i < 2; i++ {
		t0 := time.Now()
		resp, err := h.HTTPClient(60 * time.Second).Get(target)
		if err != nil {
			t.Fatalf("GET %d: %v", i, err)
		}
		n, _ := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		t.Logf("GET %d: %s, %d bytes in %s", i, resp.Status, n, time.Since(t0).Round(100*time.Millisecond))
		if resp.StatusCode >= 400 {
			t.Errorf("GET %d: %s", i, resp.Status)
		}
	}
}

// TestLiveConfigImport is the app's token import (ApiClient.init, then
// ApiClient.getConfig) through Side, the way the app will make it: HTTPS to
// key.shadowgate.online with the app's headers, through the tunnel. With
// token= set it fetches the real config; it logs statuses, sizes, times and
// the JSON field names, never a value (the config holds a private key).
// Without a token it checks the same path with a made-up token and no
// session: 404 and 401 from the API itself.
func TestLiveConfigImport(t *testing.T) {
	c, kv := liveConfig(t)
	base := kv["api"]
	if base == "" {
		base = "https://key.shadowgate.online"
	}
	version := kv["app_version"]
	if version == "" {
		version = "2.9.0"
	}
	token := kv["token"]

	side := NewSide()
	defer side.Close()
	ctx := context.Background()
	start := time.Now()

	get := func(what, target string, headers map[string]string) (Response, map[string]json.RawMessage) {
		t.Helper()
		t0 := time.Now()
		resp, err := side.Get(traced(t, ctx, what), c, target, headers)
		if err != nil {
			t.Fatalf("%s: %v (after %s)", what, err, time.Since(t0).Round(100*time.Millisecond))
		}
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(resp.Body, &fields)
		names := make([]string, 0, len(fields))
		for k := range fields {
			names = append(names, k)
		}
		sort.Strings(names)
		t.Logf("%s: HTTP %d, %d bytes in %s (%s since start) over %s, fields %v",
			what, resp.Status, len(resp.Body), time.Since(t0).Round(100*time.Millisecond),
			time.Since(start).Round(100*time.Millisecond), resp.Transport, names)
		return resp, fields
	}
	str := func(fields map[string]json.RawMessage, k string) string {
		var s string
		_ = json.Unmarshal(fields[k], &s)
		return s
	}

	if token == "" {
		resp, fields := get("init (made-up token)", base+"/api/v1/init/probe-not-a-token",
			map[string]string{"X-App-Version": version})
		if resp.Status != 404 || str(fields, "error") != "token not found" {
			t.Errorf("init with a made-up token: HTTP %d %q, want 404 token not found", resp.Status, str(fields, "error"))
		}
		resp, _ = get("config (no session)", base+"/api/v1/config",
			map[string]string{"X-App-Version": version})
		if resp.Status != 401 {
			t.Errorf("config without a session: HTTP %d, want 401", resp.Status)
		}
		return
	}

	resp, fields := get("init", base+"/api/v1/init/"+url.PathEscape(token),
		map[string]string{"X-App-Version": version})
	if resp.Status != 200 {
		t.Fatalf("init: HTTP %d %q", resp.Status, str(fields, "error"))
	}
	access := str(fields, "access_token")
	if access == "" || !strings.Contains(str(fields, "config"), "[Interface]") {
		t.Fatalf("init: no access_token or no [Interface] in config")
	}
	t.Logf("init config: %d bytes, has PrivateKey %v, has [Peer] %v",
		len(str(fields, "config")), strings.Contains(str(fields, "config"), "PrivateKey"),
		strings.Contains(str(fields, "config"), "[Peer]"))

	resp, fields = get("config", base+"/api/v1/config",
		map[string]string{"X-App-Version": version, "Authorization": "Bearer " + access})
	if resp.Status != 200 || !strings.Contains(str(fields, "config"), "[Interface]") {
		t.Fatalf("config: HTTP %d %q", resp.Status, str(fields, "error"))
	}
	t.Logf("config: %d bytes of config, subscription_expires_at set %v",
		len(str(fields, "config")), str(fields, "subscription_expires_at") != "")

	// A cold session whose TLS resumes the first one's (ticketCache): what a
	// ticket kept from an earlier import buys. With ticket_file= set, the next
	// run's init resumes from the file the way the app does after a restart.
	side.Close()
	start = time.Now()
	resp, _ = get("config (new session, resumed TLS)", base+"/api/v1/config",
		map[string]string{"X-App-Version": version, "Authorization": "Bearer " + access})
	if resp.Status != 200 {
		t.Errorf("config on a new session: HTTP %d", resp.Status)
	}
}
