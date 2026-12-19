// wgkeybot (not upstream).

// Package xrayconf turns a provider's Xray subscription into a config that
// Xray-core can run on the app's TUN (wgXrayPrepare), and keeps the secrets in
// that config out of the log (Redactor).
//
// It is pure Go with no cgo and no Xray import, so `go test ./xrayconf/` runs
// on a developer machine like dnstun/ does; the test that feeds the result to
// Xray's own loader lives here too, as a test-only import.
//
// The body carries the user's UUIDs and keys: no error this package returns
// holds any part of it. A message says what was wrong with the structure, and
// where (config N, rule K), never a value — not even the one character a JSON
// syntax error would quote.
package xrayconf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// MaxBodySize bounds the subscription body. A JSON subscription is a few
// configs of a few KiB each; 4 MiB is far past any real one and still small
// enough to parse twice on a phone.
const MaxBodySize = 4 << 20

// Options are the app's settings for the rewritten config.
type Options struct {
	// MTU of the tun inbound: the same value the VpnService gave the TUN.
	MTU int `json:"mtu"`
	// LogLevel is Xray's error-log level: debug, info, warning, error or none.
	LogLevel string `json:"log_level"`
}

// DefaultMTU is the tun inbound's MTU when the app names none: Xray's own
// default, and the VpnService's unless the app sets another.
const DefaultMTU = 1500

// Result is wgXrayPrepare's answer, marshalled as it stands.
type Result struct {
	Error   string   `json:"error"`
	Count   int      `json:"count"`
	Index   int      `json:"index"`
	Remarks []string `json:"remarks"`
	Config  string   `json:"config"`
}

// ParseOptions reads the options JSON. An empty string, or one that is not an
// object, gives the defaults: the options are the app's own, and a typo there
// is no reason to refuse the user's subscription.
func ParseOptions(s string) Options {
	var o Options
	if strings.TrimSpace(s) != "" {
		_ = json.Unmarshal([]byte(s), &o)
	}
	if o.MTU <= 0 {
		o.MTU = DefaultMTU
	}
	// The tun inbound's MTU must be the one the VpnService gave the TUN
	// (the stack sizes what it writes by it), so any value an interface can
	// have is taken as it is — 1200, the TURN default, included, although
	// below 1280 the TUN carries no IPv6. Below IPv4's 576 or above 65535 it
	// is a bug on the app's side: take the default rather than build a
	// broken inbound.
	if o.MTU < 576 || o.MTU > 65535 {
		o.MTU = DefaultMTU
	}
	o.LogLevel = NormalizeLogLevel(o.LogLevel)
	return o
}

// NormalizeLogLevel maps the app's level to one Xray knows, "warning" when it
// is empty or unknown — the level at which Xray names no destination the user
// opens ("processing from … to …" is Info).
func NormalizeLogLevel(level string) string {
	switch l := strings.ToLower(strings.TrimSpace(level)); l {
	case "debug", "info", "warning", "error", "none":
		return l
	default:
		return "warning"
	}
}

// Prepare parses the subscription body (a JSON array of Xray configs, or one
// config object), picks the one at index and rewrites it for the TUN. It
// never fails half-way: either Error is empty and Config is the runnable
// config, or Config is empty. Count and Remarks are filled whenever the body
// itself parsed, so the app can still list the servers next to the error.
func Prepare(body []byte, index int, opts Options) Result {
	res := Result{Index: index, Remarks: []string{}}
	configs, err := splitSubscription(body)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	// A JSON object is not yet a subscription: an error page such as
	// {"error":"maintenance"} with HTTP 200 would list as one nameless server,
	// and the app would save it over its last good copy and never ask the
	// spare address. So with no outbound in any config nothing is counted
	// (count 0 is the app's "unusable"). One config with outbounds is enough,
	// and the others stay in their places: the index is the app's.
	if !anyOutbounds(configs) {
		res.Error = "subscription has no outbounds in any config"
		return res
	}
	res.Count = len(configs)
	for _, c := range configs {
		r, _ := getFold(c, "remarks")
		s, _ := r.(string)
		res.Remarks = append(res.Remarks, s)
	}
	if index < 0 || index >= len(configs) {
		res.Error = fmt.Sprintf("index %d is out of range: the subscription has %d config(s)", index, len(configs))
		return res
	}
	if opts.MTU == 0 {
		opts.MTU = DefaultMTU
	}
	opts.LogLevel = NormalizeLogLevel(opts.LogLevel)
	out, err := rewrite(configs[index], opts)
	if err != nil {
		res.Error = fmt.Sprintf("config %d: %v", index, err)
		return res
	}
	res.Config = string(out)
	return res
}

// PrepareJSON is Prepare behind wgXrayPrepare: strings in, the Result as JSON
// out, with every non-ASCII character escaped (ASCIIJSON) so it crosses JNI's
// NewStringUTF intact.
func PrepareJSON(body string, index int, optionsJSON string) string {
	var res Result
	if len(body) > MaxBodySize {
		res = Result{Index: index, Remarks: []string{}, Error: "subscription body is larger than 4 MiB"}
	} else {
		res = Prepare([]byte(JavaUTF8(body)), index, ParseOptions(optionsJSON))
	}
	b, err := marshal(res)
	if err != nil {
		// Only strings and ints in there; this cannot happen, but the
		// contract is "always valid JSON".
		return `{"error":"internal error: result not encodable","count":0,"index":0,"remarks":[],"config":""}`
	}
	return string(ASCIIJSON(b))
}

// splitSubscription returns the configs of the body as decoded objects.
func splitSubscription(body []byte) ([]map[string]any, error) {
	if len(body) > MaxBodySize {
		return nil, errors.New("subscription body is larger than 4 MiB")
	}
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	if len(bytes.TrimSpace(body)) == 0 {
		return nil, errors.New("subscription body is empty")
	}
	v, err := decode(body)
	if err != nil {
		return nil, errors.New("subscription body is not valid JSON")
	}
	switch t := v.(type) {
	case map[string]any:
		return []map[string]any{t}, nil
	case []any:
		if len(t) == 0 {
			return nil, errors.New("subscription is an empty array")
		}
		out := make([]map[string]any, 0, len(t))
		for i, e := range t {
			m, ok := e.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("subscription element %d is not a JSON object", i)
			}
			out = append(out, m)
		}
		return out, nil
	default:
		return nil, errors.New("subscription is neither a config object nor an array of config objects")
	}
}

// decode keeps numbers as json.Number, so a value goes back out exactly as the
// provider wrote it (a float64 round trip would turn a large integer into
// 1e+21, or lose its last digits).
func decode(b []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	// Trailing data after the value is a broken body, not a second config.
	var extra any
	if err := d.Decode(&extra); err == nil {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

// marshal encodes without HTML escaping (Xray reads JSON, not HTML) and
// without encoding/json's trailing newline.
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// ── field access ─────────────────────────────────────────────────────────────
//
// Xray decodes its config with encoding/json into structs, and that matches
// keys case-insensitively: "Inbounds" is the inbounds as much as "inbounds".
// A rewrite that looked for the exact spelling alone would leave a provider's
// "Inbounds" in place next to our tun, and Xray would run both. So every
// lookup here folds case, and every key we write first drops all spellings of
// it.

// getFold returns the value under key, the exact spelling first, then any
// spelling that equals it case-insensitively.
func getFold(m map[string]any, key string) (any, bool) {
	if m == nil {
		return nil, false
	}
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

// delFold removes every spelling of key.
func delFold(m map[string]any, key string) {
	for k := range m {
		if strings.EqualFold(k, key) {
			delete(m, k)
		}
	}
}

// setFold replaces every spelling of key with key itself.
func setFold(m map[string]any, key string, v any) {
	delFold(m, key)
	m[key] = v
}

func stringFold(m map[string]any, key string) string {
	v, _ := getFold(m, key)
	s, _ := v.(string)
	return s
}

// stringList reads a value the way Xray's StringList does: an array of
// strings, or one string split at commas.
func stringList(v any) ([]string, bool) {
	switch t := v.(type) {
	case nil:
		return nil, true
	case string:
		return strings.Split(t, ","), true
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func toAnyList(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// ── the rewrite ──────────────────────────────────────────────────────────────

// defaultSniffing is the tun's sniffing when the provider's first inbound has
// none. Without it a connection from the TUN carries only an IP address, and
// every domain rule of the provider's routing (and its REALITY/XHTTP setups
// that route by SNI) would miss.
func defaultSniffing() map[string]any {
	return map[string]any{
		"enabled":      true,
		"destOverride": []any{"http", "tls", "quic"},
	}
}

// tunName is a fixed interface name. Android ignores it (the TUN is the
// VpnService's descriptor), but without one Xray's config builder picks a
// free utunN by listing the system's interfaces, which on Android 11+ is a
// netlink call the app may not make.
const tunName = "xray0"

func rewrite(cfg map[string]any, opts Options) ([]byte, error) {
	// Work on a copy: the caller's map is not ours to change.
	cfg = shallowCopy(cfg)

	var inbounds []map[string]any
	if v, ok := getFold(cfg, "inbounds"); ok && v != nil {
		arr, ok := v.([]any)
		if !ok {
			return nil, errors.New("inbounds is not an array")
		}
		for i, e := range arr {
			m, ok := e.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("inbound %d is not an object", i)
			}
			inbounds = append(inbounds, m)
		}
	}

	outbounds, err := objectList(cfg, "outbounds", "outbound")
	if err != nil {
		return nil, err
	}
	if len(outbounds) == 0 {
		return nil, errors.New("config has no outbounds")
	}

	var routing map[string]any
	if v, ok := getFold(cfg, "routing"); ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("routing is not an object")
		}
		routing = shallowCopy(m)
	}
	rules, err := objectList(routing, "rules", "routing rule")
	if err != nil {
		return nil, err
	}

	// The API: its section, the metrics section (an HTTP listener of its own),
	// the rules that route its inbound to it and any outbound under its tag.
	// Nothing in the app talks to them, and every one of them is a listener
	// on the phone.
	apiTag := ""
	if v, ok := getFold(cfg, "api"); ok {
		if m, ok := v.(map[string]any); ok {
			apiTag = stringFold(m, "tag")
		}
	}
	delFold(cfg, "api")
	delFold(cfg, "metrics")
	// The geodata section (Xray's app/geodata, registered in xraydistro: a
	// cron that re-reads the geo files and, with "assets", downloads up to
	// 256 MiB per file through the config's own outbound and swaps them into
	// the asset directory). The Happ client drops it from a full-JSON server
	// it connects to (decompiled APK, to9.java:601 in m(): g91.g0(config,
	// "geodata")), and so do we (2026-12-13, the user: "как в Happ"; the iOS
	// port does the same): the geo files are the app's (XrayGeoFiles: checked
	// downloads, cut to the codes in use), and a whole original swapped in by
	// Xray would undo the cut and race the app's own writes.
	delFold(cfg, "geodata")
	apiInbounds := map[string]bool{}
	if apiTag != "" {
		kept := rules[:0:0]
		for _, r := range rules {
			if stringFold(r, "outboundTag") == apiTag {
				v, _ := getFold(r, "inboundTag")
				tags, _ := stringList(v)
				for _, t := range tags {
					apiInbounds[t] = true
				}
				continue
			}
			kept = append(kept, r)
		}
		rules = kept
		keptOut := outbounds[:0:0]
		for _, o := range outbounds {
			if stringFold(o, "tag") != apiTag {
				keptOut = append(keptOut, o)
			}
		}
		outbounds = keptOut
		if len(outbounds) == 0 {
			return nil, errors.New("config has no outbounds besides the API's")
		}
	}

	// The tun takes the place of the first inbound that is not the API's: its
	// tag, so the provider's rules that name it keep matching, and its
	// sniffing, so they keep matching for the same reasons.
	tunTag := ""
	var sniffing any
	removed := map[string]bool{}
	first := true
	for _, in := range inbounds {
		tag := stringFold(in, "tag")
		if apiInbounds[tag] && tag != "" {
			continue
		}
		if first {
			first = false
			tunTag = tag
			if s, ok := getFold(in, "sniffing"); ok && s != nil {
				sniffing = s
			}
		}
		if tag != "" {
			removed[tag] = true
		}
	}
	if tunTag == "" {
		tunTag = "tun"
	}
	if sniffing == nil {
		sniffing = defaultSniffing()
	}

	// Rules: what named a removed inbound names the tun now; what named only
	// the API's inbound goes. A rule whose inboundTag list ends up empty is
	// dropped rather than kept without it: without the field it would match
	// every inbound, the tun included.
	newRules := make([]any, 0, len(rules)+1)
	for i, r := range rules {
		r = shallowCopy(r)
		if v, ok := getFold(r, "inboundTag"); ok && v != nil {
			tags, ok := stringList(v)
			if !ok {
				return nil, fmt.Errorf("routing rule %d: inboundTag is neither a string nor an array of strings", i)
			}
			seen := map[string]bool{}
			var out []string
			for _, t := range tags {
				t = strings.TrimSpace(t)
				if apiInbounds[t] {
					continue
				}
				if removed[t] {
					t = tunTag
				}
				if !seen[t] {
					seen[t] = true
					out = append(out, t)
				}
			}
			if len(out) == 0 {
				continue
			}
			setFold(r, "inboundTag", toAnyList(out))
		}
		newRules = append(newRules, r)
	}

	tun := map[string]any{
		"tag":      tunTag,
		"protocol": "tun",
		"settings": map[string]any{
			"name": tunName,
			"mtu":  opts.MTU,
		},
		"sniffing": sniffing,
	}
	setFold(cfg, "inbounds", []any{tun})

	// DNS: with name servers of its own the provider means names to be
	// resolved by Xray's DNS module, and a query arriving on the TUN reaches
	// that module only through a dns outbound. Without a dns section nothing
	// changes: port 53 is then ordinary traffic and takes the provider's
	// routing to whatever server the VpnService named.
	outList := make([]any, 0, len(outbounds)+1)
	for _, o := range outbounds {
		outList = append(outList, o)
	}
	if hasDNSServers(cfg) && !routingIsScript(routing) {
		dnsTag := ""
		for i, o := range outbounds {
			if !strings.EqualFold(stringFold(o, "protocol"), "dns") {
				continue
			}
			dnsTag = stringFold(o, "tag")
			if dnsTag == "" {
				// An untagged dns outbound cannot be named by a rule: give
				// it a tag. Not the first outbound's place in the list,
				// which stays the default route.
				o = shallowCopy(o)
				dnsTag = uniqueTag("dns-out", outbounds, tunTag, routing)
				setFold(o, "tag", dnsTag)
				outList[i] = o
			}
			break
		}
		if dnsTag == "" {
			dnsTag = uniqueTag("dns-out", outbounds, tunTag, routing)
			// Appended, never prepended: the first outbound is where
			// traffic that no rule matches goes.
			outList = append(outList, map[string]any{"protocol": "dns", "tag": dnsTag})
		}
		if len(newRules) == 0 || !isDNSRule(newRules[0].(map[string]any), tunTag, dnsTag) {
			rule := map[string]any{
				"type":        "field",
				"inboundTag":  []any{tunTag},
				"port":        "53",
				"outboundTag": dnsTag,
			}
			newRules = append([]any{rule}, newRules...)
		}
	}
	setFold(cfg, "outbounds", outList)

	if routing != nil || len(newRules) > 0 {
		if routing == nil {
			routing = map[string]any{}
		}
		if !routingIsScript(routing) || len(newRules) > 0 {
			setFold(routing, "rules", newRules)
		}
		setFold(cfg, "routing", routing)
	}

	setFold(cfg, "log", logSection(cfg, opts.LogLevel))

	// Traffic counters for wgXrayStatus: the stats feature, and the system
	// policy that makes the tun inbound count what passes it (proxy/tun's
	// Handler.Init registers inbound>>>TAG>>>traffic>>>uplink/downlink only
	// when these are on). Merged into the provider's policy, not over it.
	if v, ok := getFold(cfg, "stats"); !ok || v == nil {
		setFold(cfg, "stats", map[string]any{})
	} else if _, ok := v.(map[string]any); !ok {
		return nil, errors.New("stats is not an object")
	}
	policy := map[string]any{}
	if v, ok := getFold(cfg, "policy"); ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("policy is not an object")
		}
		policy = shallowCopy(m)
	}
	system := map[string]any{}
	if v, ok := getFold(policy, "system"); ok && v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("policy.system is not an object")
		}
		system = shallowCopy(m)
	}
	setFold(system, "statsInboundUplink", true)
	setFold(system, "statsInboundDownlink", true)
	setFold(policy, "system", system)
	setFold(cfg, "policy", policy)

	return marshal(cfg)
}

// objectList reads m[key] as an array of objects; absent or null is empty.
// anyOutbounds: at least one config carries a non-empty outbounds array.
func anyOutbounds(configs []map[string]any) bool {
	for _, c := range configs {
		if v, ok := getFold(c, "outbounds"); ok {
			if arr, ok := v.([]any); ok && len(arr) > 0 {
				return true
			}
		}
	}
	return false
}

func objectList(m map[string]any, key, what string) ([]map[string]any, error) {
	v, ok := getFold(m, key)
	if !ok || v == nil {
		return nil, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s list is not an array", what)
	}
	out := make([]map[string]any, 0, len(arr))
	for i, e := range arr {
		o, ok := e.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s %d is not an object", what, i)
		}
		out = append(out, o)
	}
	return out, nil
}

func shallowCopy(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func hasDNSServers(cfg map[string]any) bool {
	v, ok := getFold(cfg, "dns")
	if !ok {
		return false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	s, _ := getFold(m, "servers")
	arr, _ := s.([]any)
	return len(arr) > 0
}

// routingIsScript: Xray's routing may be a script instead of rules, and then
// refuses rules next to it. There is nothing we can add to such a routing.
func routingIsScript(routing map[string]any) bool {
	return stringFold(routing, "script") != ""
}

// isDNSRule reports whether r already sends the tun's port 53, all of it, to
// the dns outbound: the provider's own copy of the rule we would add.
func isDNSRule(r map[string]any, tunTag, dnsTag string) bool {
	for k := range r {
		switch strings.ToLower(k) {
		case "type", "ruletag", "inboundtag", "port", "outboundtag":
		default:
			// Anything else narrows the match (network, domain, ip…).
			return false
		}
	}
	if stringFold(r, "outboundTag") != dnsTag {
		return false
	}
	switch p, _ := getFold(r, "port"); t := p.(type) {
	case string:
		if strings.TrimSpace(t) != "53" {
			return false
		}
	case json.Number:
		if t.String() != "53" {
			return false
		}
	default:
		return false
	}
	if v, ok := getFold(r, "inboundTag"); ok && v != nil {
		tags, _ := stringList(v)
		for _, t := range tags {
			if t == tunTag {
				return true
			}
		}
		return false
	}
	return true
}

// uniqueTag returns base, or base-2, base-3… whichever no outbound, balancer or
// the tun carries.
func uniqueTag(base string, outbounds []map[string]any, tunTag string, routing map[string]any) string {
	taken := map[string]bool{tunTag: true}
	for _, o := range outbounds {
		taken[stringFold(o, "tag")] = true
	}
	if bs, err := objectList(routing, "balancers", "balancer"); err == nil {
		for _, b := range bs {
			taken[stringFold(b, "tag")] = true
		}
	}
	tag := base
	for n := 2; taken[tag]; n++ {
		tag = fmt.Sprintf("%s-%d", base, n)
	}
	return tag
}

// Summary is what the start log says about a config: never the config.
type Summary struct {
	Outbounds int
	TunTag    string
}

// Summarize reads the outbound count and the tun inbound's tag.
func Summarize(config []byte) (Summary, error) {
	v, err := decode(config)
	if err != nil {
		return Summary{}, errors.New("config is not valid JSON")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return Summary{}, errors.New("config is not a JSON object")
	}
	var s Summary
	outs, err := objectList(m, "outbounds", "outbound")
	if err != nil {
		return Summary{}, err
	}
	s.Outbounds = len(outs)
	ins, err := objectList(m, "inbounds", "inbound")
	if err != nil {
		return Summary{}, err
	}
	for _, in := range ins {
		if strings.EqualFold(stringFold(in, "protocol"), "tun") {
			s.TunTag = stringFold(in, "tag")
			break
		}
	}
	return s, nil
}

// EnforceLog applies the log rules of the rewrite to a config about to start:
// wgXrayStart's log_level (when given; otherwise the config's own, which
// Prepare set), no access log, no DNS log, no log file. wgXrayStart does it
// itself rather than trust that the config came from Prepare unchanged — a
// config with an access log would put every site the user opens into the
// journal the user exports.
func EnforceLog(config []byte, level string) ([]byte, error) {
	v, err := decode(config)
	if err != nil {
		return nil, errors.New("config is not valid JSON")
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("config is not a JSON object")
	}
	if strings.TrimSpace(level) == "" {
		if l, ok := getFold(m, "log"); ok {
			if lm, ok := l.(map[string]any); ok {
				level = stringFold(lm, "loglevel")
			}
		}
	}
	setFold(m, "log", logSection(m, level))
	return marshal(m)
}

// logSection is the log section we run with: the given level, no access log
// (it names every site the user opens), no DNS log (the same, by name), and no
// file anywhere — the error log goes to Xray's console handler, which the app
// replaces with one that writes to logcat through the Redactor. Only the
// provider's maskAddress survives: it hides more, never less.
func logSection(cfg map[string]any, level string) map[string]any {
	logCfg := map[string]any{
		"loglevel": NormalizeLogLevel(level),
		"access":   "none",
		"dnsLog":   false,
	}
	if l, ok := getFold(cfg, "log"); ok {
		if lm, ok := l.(map[string]any); ok {
			if mask := stringFold(lm, "maskAddress"); mask != "" {
				logCfg["maskAddress"] = mask
			}
		}
	}
	return logCfg
}
