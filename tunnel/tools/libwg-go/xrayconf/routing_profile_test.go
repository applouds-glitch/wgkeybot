// wgkeybot (not upstream).

package xrayconf

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	"google.golang.org/protobuf/proto"

	_ "golang.zx2c4.com/wireguard/android/xraydistro"
)

// The app applies the panel's Happ routing profile to a server's config before
// wgXrayPrepare (ui: xray.HappRouting, 2026-12-11). These tests feed such a
// config — the provider's fixture with the routing and dns sections HappRouting
// writes for the live "Bypass RU" profile — through Prepare and Xray's own
// loader: the profile's DNS must coexist with the port-53 rule Prepare adds,
// and a profile Xray cannot take must be refused at load, where wgXrayStart
// answers -1 and the app retries without the profile.

// writeGeoFiles puts a geosite.dat and a geoip.dat with the codes the profile
// names into a temporary asset directory, and points Xray at it.
func writeGeoFiles(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	sites := &geodata.GeoSiteList{Entry: []*geodata.GeoSite{
		{Code: "PRIVATE", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "lan"}}},
		{Code: "CATEGORY-RU", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "ru"}}},
		{Code: "CATEGORY-ADS-ALL", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: "ads.example"}}},
	}}
	ips := &geodata.GeoIPList{Entry: []*geodata.GeoIP{
		{Code: "PRIVATE", Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}}},
		{Code: "DIRECT", Cidr: []*geodata.CIDR{{Ip: []byte{77, 88, 0, 0}, Prefix: 16}}},
	}}
	for name, m := range map[string]proto.Message{"geosite.dat": sites, "geoip.dat": ips} {
		b, err := proto.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(platform.AssetLocation, dir)
}

// withProfile is providerConfig as HappRouting.apply leaves it for the
// "Bypass RU" profile (DoH 8.8.8.8 remote, 77.88.8.8 domestic, order
// block-proxy-direct, GlobalProxy true): the resolvers pinned first, the
// provider's own rules, then the lists; the dns servers replaced, its other
// keys kept. directSites stands for the direct list's sites (a test changes it).
func withProfile(t *testing.T, directSites []any) string {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal([]byte(providerConfig), &cfg); err != nil {
		t.Fatal(err)
	}
	routing := cfg["routing"].(map[string]any)
	own := routing["rules"].([]any)
	rules := []any{
		map[string]any{"type": "field", "ip": []any{"8.8.8.8"}, "outboundTag": "proxy"},
		map[string]any{"type": "field", "ip": []any{"77.88.8.8"}, "outboundTag": "direct"},
	}
	rules = append(rules, own...)
	rules = append(rules,
		map[string]any{"type": "field", "domain": []any{"geosite:category-ads-all"}, "outboundTag": "block"},
		map[string]any{"type": "field", "domain": []any{"domain:blocked.example"}, "outboundTag": "proxy"},
		map[string]any{"type": "field", "domain": directSites, "outboundTag": "direct"},
		map[string]any{"type": "field", "ip": []any{"geoip:private", "geoip:direct"}, "outboundTag": "direct"},
	)
	routing["rules"] = rules
	routing["domainStrategy"] = "IPIfNonMatch"
	cfg["dns"] = map[string]any{
		"servers": []any{
			map[string]any{"address": "https://8.8.8.8/dns-query"},
			map[string]any{"address": "https://77.88.8.8/dns-query", "domains": directSites, "skipFallback": true},
		},
		"hosts":         map[string]any{"dns.panel.example": "8.8.4.4"},
		"queryStrategy": "UseIPv4",
	}
	b, err := json.Marshal([]any{cfg})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// loadInXray is wgXrayStart's path up to Start: the JSON loader (where geo
// files are read, and a missing code refuses the config) and core.New (where
// the matchers are built). Either error is wgXrayStart's -1.
func loadInXray(t *testing.T, config string) error {
	t.Helper()
	cfg, err := EnforceLog([]byte(config), "error")
	if err != nil {
		t.Fatal(err)
	}
	pb, err := serial.LoadJSONConfig(bytes.NewReader(cfg))
	if err != nil {
		return err
	}
	inst, err := core.New(pb)
	if err != nil {
		return err
	}
	_ = inst.Close()
	return nil
}

func TestProfileDNSCoexistsWithPrepare(t *testing.T) {
	writeGeoFiles(t)
	res := Prepare([]byte(withProfile(t, []any{"geosite:private", "geosite:category-ru"})), 0, Options{MTU: 1500})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(res.Config), &cfg); err != nil {
		t.Fatal(err)
	}

	// The first rule is Prepare's: the tun's port 53, TCP and UDP alike, to
	// the dns outbound — ahead of the profile's resolver pins, so a query the
	// system sends to the VPN's DNS address (1.1.1.1) is answered by Xray's
	// DNS module and never leaves as plain UDP by the lists below.
	rules := rulesOf(t, cfg)
	first := rules[0]
	if first["port"] != "53" || first["outboundTag"] != "dns-out" || first["network"] != nil {
		t.Fatalf("first rule = %v", first)
	}
	if tags, _ := first["inboundTag"].([]any); len(tags) != 1 || tags[0] != "socks" {
		t.Fatalf("first rule's inbound = %v", first["inboundTag"])
	}
	// Then the pins, unchanged; no other rule names the tun's port 53.
	if ip, _ := rules[1]["ip"].([]any); len(ip) != 1 || ip[0] != "8.8.8.8" || rules[1]["outboundTag"] != "proxy" {
		t.Fatalf("second rule = %v", rules[1])
	}
	for i, r := range rules[1:] {
		if r["outboundTag"] == "dns-out" {
			t.Errorf("rule %d also goes to dns-out: %v", i+1, r)
		}
	}

	// The dns outbound is appended: the proxy stays first, the default route
	// GlobalProxy=true relies on.
	outs := cfg["outbounds"].([]any)
	if outs[0].(map[string]any)["tag"] != "proxy" {
		t.Fatalf("first outbound = %v", outs[0])
	}
	if last := outs[len(outs)-1].(map[string]any); last["protocol"] != "dns" || last["tag"] != "dns-out" {
		t.Fatalf("last outbound = %v", last)
	}

	// The profile's dns section reaches Xray as written.
	dns := cfg["dns"].(map[string]any)
	if servers := dns["servers"].([]any); len(servers) != 2 {
		t.Fatalf("dns servers = %v", servers)
	}
	if dns["queryStrategy"] != "UseIPv4" {
		t.Errorf("queryStrategy = %v", dns["queryStrategy"])
	}

	if err := loadInXray(t, res.Config); err != nil {
		t.Fatalf("Xray refuses the config with the profile: %v", NewRedactor([]byte(res.Config)).Redact(err.Error()))
	}
}

// A code the downloaded geosite.dat lacks: Prepare cannot know, Xray refuses
// at load. That is the refusal XrayLaunch's fallback answers.
func TestProfileWithUnknownGeoCodeIsRefusedAtLoad(t *testing.T) {
	writeGeoFiles(t)
	res := Prepare([]byte(withProfile(t, []any{"geosite:category-gov-ru"})), 0, Options{})
	if res.Error != "" {
		t.Fatalf("Prepare checks no geo code, yet refused: %s", res.Error)
	}
	err := loadInXray(t, res.Config)
	if err == nil {
		t.Fatal("a geosite code missing from the file was accepted")
	}
	if !strings.Contains(err.Error(), "CATEGORY-GOV-RU") {
		t.Logf("refused, with: %v", err)
	}
	// The same server without the profile loads: the fallback has a config to run.
	plain := Prepare([]byte("["+providerConfig+"]"), 0, Options{})
	if plain.Error != "" {
		t.Fatal(plain.Error)
	}
	if err := loadInXray(t, plain.Config); err != nil {
		t.Fatalf("the fallback is refused too: %v", err)
	}
}

// A regexp Java compiles (the app's check) and Go's RE2 does not.
func TestProfileWithJavaOnlyRegexpIsRefused(t *testing.T) {
	writeGeoFiles(t)
	res := Prepare([]byte(withProfile(t, []any{`regexp:^(?=ads)\w+\.example$`})), 0, Options{})
	if res.Error != "" {
		t.Fatalf("Prepare checks no regexp, yet refused: %s", res.Error)
	}
	if err := loadInXray(t, res.Config); err == nil {
		t.Fatal("a lookahead regexp was accepted")
	}
}
