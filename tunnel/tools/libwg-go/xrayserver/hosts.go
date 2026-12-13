// wgkeybot (not upstream).

package xrayserver

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
)

// notServers are outbound protocols that dial no server of their own.
var notServers = map[string]bool{
	"freedom":   true,
	"blackhole": true,
	"dns":       true,
	"loopback":  true,
}

// Hosts lists the server names (not IP literals) the config's outbounds dial:
// settings.vnext[].address (VLESS, VMess), settings.servers[].address (Trojan,
// Shadowsocks, SOCKS, HTTP) and settings.address (Xray's flat form). Keys are
// matched without regard to case, as Xray's encoding/json does. A config that
// does not parse has none: Xray refuses it anyway.
func Hosts(config []byte) []string {
	var cfg map[string]any
	if json.Unmarshal(config, &cfg) != nil {
		return nil
	}
	var out []string
	add := func(v any) {
		s, ok := v.(string)
		if !ok {
			return
		}
		h := normalize(s)
		if h == "" || slices.Contains(out, h) {
			return
		}
		if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			return
		}
		out = append(out, h)
	}
	outbounds, _ := fold(cfg, "outbounds").([]any)
	for _, o := range outbounds {
		ob, ok := o.(map[string]any)
		if !ok {
			continue
		}
		if p, _ := fold(ob, "protocol").(string); notServers[strings.ToLower(p)] {
			continue
		}
		settings, ok := fold(ob, "settings").(map[string]any)
		if !ok {
			continue
		}
		add(fold(settings, "address"))
		for _, list := range []string{"vnext", "servers"} {
			items, _ := fold(settings, list).([]any)
			for _, it := range items {
				if m, ok := it.(map[string]any); ok {
					add(fold(m, "address"))
				}
			}
		}
	}
	return out
}

// fold is m[key] with the key matched without regard to case: the exact
// spelling first, as encoding/json does.
func fold(m map[string]any, key string) any {
	if v, ok := m[key]; ok {
		return v
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return nil
}
