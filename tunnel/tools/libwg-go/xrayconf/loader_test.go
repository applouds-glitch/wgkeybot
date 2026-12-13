// wgkeybot (not upstream).

package xrayconf

import (
	"bytes"
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/proxy/tun"

	_ "golang.zx2c4.com/wireguard/android/xraydistro"
)

// The rewritten config is one Xray-core accepts: its own JSON loader builds
// it, core.New wires every feature (without Start, which would open the TUN),
// and the tun inbound has registered the counters wgXrayStatus reads. The
// core is the library's own (xraydistro), so a protocol or transport left out
// of the distro list would fail here.
func TestPreparedConfigLoadsInXray(t *testing.T) {
	res := Prepare([]byte("["+providerConfig+"]"), 0, Options{MTU: 1400, LogLevel: "error"})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	cfg, err := EnforceLog([]byte(res.Config), "error")
	if err != nil {
		t.Fatal(err)
	}
	pb, err := serial.LoadJSONConfig(bytes.NewReader(cfg))
	if err != nil {
		t.Fatalf("Xray refuses the config: %v", NewRedactor(cfg).Redact(err.Error()))
	}
	if len(pb.Inbound) != 1 || pb.Inbound[0].Tag != "socks" {
		t.Fatalf("inbounds = %v", pb.Inbound)
	}
	msg, err := pb.Inbound[0].ProxySettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	tc, ok := msg.(*tun.Config)
	if !ok || tc.MTU != 1400 {
		t.Fatalf("inbound settings = %T %v", msg, msg)
	}
	if len(pb.Outbound) != 4 {
		t.Errorf("outbounds = %d, want 4", len(pb.Outbound))
	}

	inst, err := core.New(pb)
	if err != nil {
		t.Fatalf("core.New: %v", NewRedactor(cfg).Redact(err.Error()))
	}
	defer inst.Close()
	sm, ok := inst.GetFeature(stats.ManagerType()).(stats.Manager)
	if !ok {
		t.Fatal("no stats manager")
	}
	for _, dir := range []string{"uplink", "downlink"} {
		if sm.GetCounter("inbound>>>socks>>>traffic>>>"+dir) == nil {
			t.Errorf("tun %s counter not registered", dir)
		}
	}
}

// Xray's own errors quote config values; the Redactor takes them out.
func TestXrayErrorsAreRedacted(t *testing.T) {
	bad := strings.Replace(providerConfig, `"publicKey": "`+testPublicKey+`"`, `"publicKey": "`+testPublicKey+`!!"`, 1)
	res := Prepare([]byte(bad), 0, Options{})
	if res.Error != "" {
		t.Fatal(res.Error)
	}
	_, err := serial.LoadJSONConfig(strings.NewReader(res.Config))
	if err == nil {
		t.Fatal("a broken REALITY key was accepted")
	}
	if !strings.Contains(err.Error(), testPublicKey) {
		t.Logf("Xray's error does not quote the key this time: %s", NewRedactor([]byte(res.Config)).Redact(err.Error()))
	}
	got := NewRedactor([]byte(res.Config)).Redact(err.Error())
	for _, secret := range []string{testPublicKey, testUUID, testShortID} {
		if strings.Contains(got, secret) {
			t.Errorf("redacted error still holds a secret: %s", got)
		}
	}
}
