// wgkeybot (not upstream).

package xrayconf

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	_ "golang.zx2c4.com/wireguard/android/xraydistro"
)

// UseChunkFiles (ui: xray.GeoDat / XrayGeoFiles, 2026-12-11): the app cuts
// geoip.dat and geosite.dat down to the codes its config reads, copying each
// kept entry byte for byte. cutGeoList is that rule written again in Go (no
// binary fixture, no Kotlin here): top-level field 1 entries whose first field
// is a code with a one-byte length in the wanted set, the first of each code,
// in file order. The tests prove that such a cut is what Xray's own loader
// reads for `geosite:` (attributes included) and `geoip:` rules, and that a
// code left out is refused at load as it is with the full file.

// The codes are this file's own: Xray caches matchers by file and code, and
// the other tests' geo files use the usual names with other contents.
const (
	cutSite   = "WGK-CUT-SITE"
	cutOther  = "WGK-CUT-OTHER"
	cutAds    = "WGK-CUT-ADS"
	cutIP     = "WGK-CUT-IP"
	cutIPDrop = "WGK-CUT-IP-DROP"
)

func cutGeoList(t *testing.T, full []byte, wanted ...string) []byte {
	t.Helper()
	want := map[string]bool{}
	for _, w := range wanted {
		want[w] = true
	}
	seen := map[string]bool{}
	var out []byte
	b := full
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 || typ != protowire.BytesType {
			t.Fatalf("not a geo list: tag %d", n)
		}
		v, m := protowire.ConsumeBytes(b[n:])
		if m < 0 {
			t.Fatal("not a geo list: length")
		}
		raw := b[:n+m]
		b = b[n+m:]
		if num != 1 || len(v) < 2 || v[0] != 0x0A || int(v[1]) > 127 || len(v) < 2+int(v[1]) {
			continue
		}
		code := string(v[2 : 2+int(v[1])])
		if want[code] && !seen[code] {
			seen[code] = true
			out = append(out, raw...)
		}
	}
	return out
}

func marshalProto(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGeoCutIsWhatXrayLoads(t *testing.T) {
	cn := &geodata.Domain_Attribute{Key: "cn", TypedValue: &geodata.Domain_Attribute_BoolValue{BoolValue: true}}
	site := &geodata.GeoSite{Code: cutSite, Domain: []*geodata.Domain{
		{Type: geodata.Domain_Domain, Value: "cn-only.example", Attribute: []*geodata.Domain_Attribute{cn}},
		{Type: geodata.Domain_Domain, Value: "everywhere.example"},
	}}
	other := &geodata.GeoSite{Code: cutOther, Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: "other.example"}}}
	ads := &geodata.GeoSite{Code: cutAds, Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: "ads.example"}}}
	dup := &geodata.GeoSite{Code: cutSite, Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: "second.example"}}}
	ip := &geodata.GeoIP{Code: cutIP, Cidr: []*geodata.CIDR{{Ip: []byte{10, 0, 0, 0}, Prefix: 8}}}
	ipDrop := &geodata.GeoIP{Code: cutIPDrop, Cidr: []*geodata.CIDR{{Ip: []byte{77, 88, 0, 0}, Prefix: 16}}}

	fullSites := marshalProto(t, &geodata.GeoSiteList{Entry: []*geodata.GeoSite{other, site, ads, dup}})
	fullIPs := marshalProto(t, &geodata.GeoIPList{Entry: []*geodata.GeoIP{ipDrop, ip}})
	sites := cutGeoList(t, fullSites, cutSite, cutOther)
	ips := cutGeoList(t, fullIPs, cutIP)

	// Byte for byte the list of the kept entries alone, in file order, the
	// second entry of a code gone.
	if want := marshalProto(t, &geodata.GeoSiteList{Entry: []*geodata.GeoSite{other, site}}); !bytes.Equal(sites, want) {
		t.Fatal("the geosite cut is not the list of the kept entries")
	}
	if want := marshalProto(t, &geodata.GeoIPList{Entry: []*geodata.GeoIP{ip}}); !bytes.Equal(ips, want) {
		t.Fatal("the geoip cut is not the list of the kept entry")
	}

	dir := t.TempDir()
	for name, b := range map[string][]byte{"geosite.dat": sites, "geoip.dat": ips} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(platform.AssetLocation, dir)

	// Xray's matchers built from the cut, as the router builds them; the
	// rule's code in lower case, as a profile writes it.
	rules, err := geodata.ParseDomainRules([]string{"geosite:" + strings.ToLower(cutSite) + "@cn"}, geodata.Domain_Substr)
	if err != nil {
		t.Fatalf("geosite rule on the cut: %v", err)
	}
	dm, err := geodata.DomainReg.BuildDomainMatcher(rules)
	if err != nil {
		t.Fatal(err)
	}
	// The attribute filter still applies: Xray filters after loading the whole entry.
	if !dm.MatchAny("www.cn-only.example") || dm.MatchAny("everywhere.example") {
		t.Fatal("geosite:…@cn does not match as it would with the full file")
	}
	ipRules, err := geodata.ParseIPRules([]string{"geoip:" + strings.ToLower(cutIP)})
	if err != nil {
		t.Fatalf("geoip rule on the cut: %v", err)
	}
	im, err := geodata.IPReg.BuildIPMatcher(ipRules)
	if err != nil {
		t.Fatal(err)
	}
	if !im.Match(net.ParseAddress("10.1.2.3").IP()) || im.Match(net.ParseAddress("77.88.1.1").IP()) {
		t.Fatal("geoip rule does not match as it would with the full file")
	}

	// A code the cut left out is refused at load, the app's reason to drop
	// such an entry before Xray sees it.
	if _, err := geodata.ParseDomainRules([]string{"geosite:" + strings.ToLower(cutAds)}, geodata.Domain_Substr); err == nil {
		t.Fatal("a code left out of the cut was accepted")
	}
	if _, err := geodata.ParseIPRules([]string{"geoip:" + strings.ToLower(cutIPDrop)}); err == nil {
		t.Fatal("an IP code left out of the cut was accepted")
	}

	// And a whole config reading the cut loads through Prepare, the JSON
	// loader and core.New.
	cfg := strings.Replace(providerConfig,
		`{"type": "field", "ip": ["10.0.0.0/8", "192.168.0.0/16"], "outboundTag": "direct"}`,
		`{"type": "field", "ip": ["geoip:`+strings.ToLower(cutIP)+`"], "outboundTag": "direct"},
		 {"type": "field", "domain": ["geosite:`+strings.ToLower(cutSite)+`@cn", "geosite:`+strings.ToLower(cutOther)+`"], "outboundTag": "direct"}`, 1)
	if cfg == providerConfig {
		t.Fatal("the fixture changed: no rule replaced")
	}
	res := Prepare([]byte(cfg), 0, Options{})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	if err := loadInXray(t, res.Config); err != nil {
		t.Fatalf("Xray refuses a config on the cut files: %v", NewRedactor([]byte(res.Config)).Redact(err.Error()))
	}
}
