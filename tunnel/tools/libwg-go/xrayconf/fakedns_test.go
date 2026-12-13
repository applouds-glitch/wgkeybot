// wgkeybot (not upstream).

package xrayconf

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/infra/conf/serial"

	_ "golang.zx2c4.com/wireguard/android/xraydistro"
)

// FakeDNS (ui: xray.HappRouting.applyFakeDns, 2026-12-11): the app writes the
// fakedns pool, puts "fakedns" first among the dns servers and sets sniffing
// with fakedns on every inbound of the server's config; Prepare then replaces
// the inbounds with the tun and copies the first one's sniffing onto it. This
// test feeds such a config — the JSON the Kotlin test pins, on the provider's
// fixture — through Prepare and Xray's own loader and core.New.

// withFakeDNS is withProfile with what applyFakeDns adds (IPv4 TUN).
func withFakeDNS(t *testing.T) string {
	t.Helper()
	var arr []map[string]any
	if err := json.Unmarshal([]byte(withProfile(t, []any{"geosite:private", "geosite:category-ru"})), &arr); err != nil {
		t.Fatal(err)
	}
	cfg := arr[0]
	d := cfg["dns"].(map[string]any)
	d["servers"] = append([]any{"fakedns"}, d["servers"].([]any)...)
	cfg["fakedns"] = map[string]any{"ipPool": "198.18.0.0/15", "poolSize": 65535}
	for _, in := range cfg["inbounds"].([]any) {
		m := in.(map[string]any)
		// The fixture's socks inbound had http+tls and routeOnly true; the app
		// keeps its sniffers, adds fakedns and turns routeOnly and metadataOnly off.
		m["sniffing"] = map[string]any{
			"enabled":      true,
			"destOverride": []any{"http", "tls", "fakedns"},
			"metadataOnly": false,
			"routeOnly":    false,
		}
	}
	b, err := json.Marshal([]any{cfg})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFakeDNSConfigSurvivesPrepareAndLoads(t *testing.T) {
	writeGeoFiles(t)
	res := Prepare([]byte(withFakeDNS(t)), 0, Options{MTU: 1500})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(res.Config), &cfg); err != nil {
		t.Fatal(err)
	}

	// One inbound, the tun, under the first inbound's tag, with its sniffing.
	ins := cfg["inbounds"].([]any)
	if len(ins) != 1 {
		t.Fatalf("inbounds = %v", ins)
	}
	tun := ins[0].(map[string]any)
	if tun["protocol"] != "tun" || tun["tag"] != "socks" {
		t.Fatalf("tun = %v", tun)
	}
	sn := tun["sniffing"].(map[string]any)
	if !slices.Contains(sn["destOverride"].([]any), any("fakedns")) || sn["routeOnly"] != false || sn["metadataOnly"] != false {
		t.Fatalf("tun sniffing = %v", sn)
	}
	// The pool and the server list pass through; the port-53 rule stays first.
	if fd, _ := cfg["fakedns"].(map[string]any); fd["ipPool"] != "198.18.0.0/15" {
		t.Fatalf("fakedns = %v", cfg["fakedns"])
	}
	if s := cfg["dns"].(map[string]any)["servers"].([]any); s[0] != "fakedns" || len(s) != 3 {
		t.Fatalf("dns servers = %v", s)
	}
	if first := rulesOf(t, cfg)[0]; first["port"] != "53" || first["outboundTag"] != "dns-out" {
		t.Fatalf("first rule = %v", first)
	}

	// Xray's loader: the tun's receiver settings carry the fakedns sniffer.
	conf, err := EnforceLog([]byte(res.Config), "error")
	if err != nil {
		t.Fatal(err)
	}
	pb, err := serial.LoadJSONConfig(bytes.NewReader(conf))
	if err != nil {
		t.Fatalf("Xray refuses the FakeDNS config: %v", NewRedactor(conf).Redact(err.Error()))
	}
	rs, err := pb.Inbound[0].ReceiverSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	rc, ok := rs.(*proxyman.ReceiverConfig)
	if !ok || rc.SniffingSettings == nil {
		t.Fatalf("receiver settings = %T %v", rs, rs)
	}
	ss := rc.SniffingSettings
	if !ss.Enabled || !slices.Contains(ss.DestinationOverride, "fakedns") || ss.RouteOnly || ss.MetadataOnly {
		t.Fatalf("tun sniffing in Xray = %v", ss)
	}

	// core.New wires the fakedns feature; its pool is the one written.
	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", NewRedactor(conf).Redact(err.Error()))
	}
	defer inst.Close()
	f := inst.GetFeature((*dns.FakeDNSEngine)(nil))
	if f == nil {
		t.Fatal("no FakeDNS engine")
	}
	if err := f.Start(); err != nil {
		t.Fatal(err)
	}
	rev0, ok := f.(dns.FakeDNSEngineRev0)
	if !ok {
		t.Fatalf("engine %T", f)
	}
	if !rev0.IsIPInIPPool(net.ParseAddress("198.19.255.1")) || rev0.IsIPInIPPool(net.ParseAddress("198.20.0.1")) {
		t.Fatal("the pool is not 198.18.0.0/15")
	}
	ips := rev0.GetFakeIPForDomain3("example.org", true, false)
	if len(ips) != 1 || !rev0.IsIPInIPPool(ips[0]) || rev0.GetDomainFromFakeDNS(ips[0]) != "example.org" {
		t.Fatalf("fake answer = %v", ips)
	}
	// No IPv6 pool on an IPv4 TUN: an AAAA query gets no fake address.
	if v6 := rev0.GetFakeIPForDomain3("example.org", false, true); len(v6) != 0 {
		t.Fatalf("IPv6 fake answer = %v", v6)
	}
}
