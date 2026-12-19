/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

// The Xray prototype (2026-12-11): a second VPN core beside WireGuard. Xray-core
// is linked into this library rather than loaded as libXray's AAR, because a
// process holds one Go runtime and this library already is one. The app hands
// it the VpnService's TUN and a config from wgXrayPrepare (xrayconf/); Xray's
// tun inbound runs its own TCP/IP stack on the descriptor, and every socket
// Xray opens is protected and bound to the physical network like the TURN
// proxy's.
//
// Nothing here runs before the first wgXrayStart: the hooks below are
// installed by it, so the WireGuard/TURN paths and the host tests meet none of
// this unless they start Xray.

/*
#include <stdlib.h>
#include <android/log.h>
extern int wgProtectSocketDirect(int fd);
extern int wgProtectSocketNoBind(int fd);
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	xlog "github.com/xtls/xray-core/app/log"
	clog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"

	"golang.zx2c4.com/wireguard/android/xrayconf"
	_ "golang.zx2c4.com/wireguard/android/xraydistro"
	"golang.zx2c4.com/wireguard/android/xrayreset"
	"golang.zx2c4.com/wireguard/android/xrayserver"
)

// wgXrayStart's return codes (TurnBackend.XRAY_*).
const (
	xrayStartOK             = 0
	xrayStartConfigRejected = -1
	xrayStartAlreadyRunning = -2
	xrayStartFailed         = -3
)

var (
	// xrayMu serialises start and stop; at most one instance exists.
	xrayMu   sync.Mutex
	xrayInst *core.Instance

	// xrayActive is true from just before core.New until the instance is
	// closed: the window in which Xray's sockets are protected. Outside it
	// the hooks refuse every socket (xrayDialerControl).
	xrayActive atomic.Bool

	// xrayRedact masks the running config's secrets in every line Xray logs
	// and in last_error. Replaced at each start, before core.New.
	xrayRedact atomic.Pointer[xrayconf.Redactor]

	xrayHooksOnce sync.Once
)

// xrayStatus is what wgXrayStatus reports, under its own lock so that a poll
// once a second never waits behind a start or a stop holding xrayMu.
var xrayStatus struct {
	sync.Mutex
	since     time.Time
	up, down  stats.Counter
	lastError string
}

// ── logging ──────────────────────────────────────────────────────────────────

var xrayLogTag = C.CString("WireGuard/Xray")

// xrayWrite sends one line to logcat under WireGuard/Xray (PersistentLog keeps
// WireGuard/* tags) with the [XRAY] prefix, through the Redactor (the config's
// secrets), the scrubber (every site, address and URL: xrayconf.ScrubLine, as
// the iOS client, 2026-12-13) and AndroidLogger, which also masks the API's
// mirror.
func xrayWrite(level C.int, line string) {
	AndroidLogger{level: level, tag: xrayLogTag}.write("[XRAY] " + xrayconf.ScrubLine(xrayRedact.Load().Redact(line)))
}

func xrayLog(format string, args ...interface{}) {
	xrayWrite(C.ANDROID_LOG_INFO, fmt.Sprintf(format, args...))
}

func xrayErrorLog(format string, args ...interface{}) {
	xrayWrite(C.ANDROID_LOG_ERROR, fmt.Sprintf(format, args...))
}

// xrayLogHandler is Xray's log handler: its console and file handlers are
// replaced with this one (xrayInstallHooks), so its error log reaches logcat
// and nothing of it reaches a file or stdout (which Android sends nowhere).
type xrayLogHandler struct{}

func (xrayLogHandler) Handle(msg clog.Message) {
	g, ok := msg.(*clog.GeneralMessage)
	if !ok {
		// Access and DNS logs name the sites the user opens. The config
		// turns both off (xrayconf.EnforceLog); this is the second lock on
		// the same door.
		return
	}
	level := C.int(C.ANDROID_LOG_INFO)
	switch g.Severity {
	case clog.Severity_Error:
		level = C.ANDROID_LOG_ERROR
	case clog.Severity_Warning:
		level = C.ANDROID_LOG_WARN
	case clog.Severity_Debug:
		level = C.ANDROID_LOG_DEBUG
	}
	// GeneralMessage.String() carries the severity: "[Warning] …". Scrubbed
	// before anything else sees it, so identical lines are told apart by what
	// is left — a burst of DNS errors at a network change, one per site, is
	// one line then — and last_error carries no host either.
	line := xrayconf.ScrubLine(xrayRedact.Load().Redact(g.String()))
	if out := xrayconf.XrayRepeats.Pass(line); out != "" {
		xrayWrite(level, out)
	}
	if g.Severity == clog.Severity_Error && xrayActive.Load() {
		// The latest error of the running instance is the best answer to
		// "why does nothing load" that the status can give: Xray goes on
		// running through a dead server, it only says so here.
		xraySetLastError(line)
	}
}

// xraySetLastError keeps a redacted, scrubbed, bounded copy for wgXrayStatus.
func xraySetLastError(s string) {
	s = xrayconf.ScrubLine(xrayRedact.Load().Redact(s))
	if len(s) > 512 {
		s = s[:512] + "…"
	}
	xrayStatus.Lock()
	xrayStatus.lastError = s
	xrayStatus.Unlock()
}

// ── sockets ──────────────────────────────────────────────────────────────────

var errXrayNotRunning = errors.New("no Xray instance is running; refusing a socket that would go unprotected")

// xrayProtectFD keeps one of Xray's outgoing sockets out of the TUN and binds
// it to the physical network (wgProtectSocketDirect: the TURN proxy's
// protect-and-bind, silent on success, since Xray opens one per proxied
// connection). A var so that a host test can make it refuse.
var xrayProtectFD = func(fd uintptr) bool { return C.wgProtectSocketDirect(C.int(fd)) == 0 }

// xrayProtectListenerFD is protect without the bind, for a listening socket:
// bound to the physical network it would answer a local client from the
// mobile interface (see wgProtectSocketNoBind in jni.c).
var xrayProtectListenerFD = func(fd uintptr) bool { return C.wgProtectSocketNoBind(C.int(fd)) == 0 }

// xrayDialerControl is registered with internet.RegisterDialerController. It
// runs only for sockets Xray itself opens — its system dialer
// (transport/internet/system_dialer.go) and its local DNS client
// (features/dns/localdns) are the only readers of internet.Controllers — never
// for the TURN, DNS-tunnel or tether sockets of this package, which dial with
// their own net.Dialer. An Xray socket that is not protected would be routed
// into the TUN, back into Xray: a loop, so the dial fails instead, and so it
// does outside an instance's life.
func xrayDialerControl(network, address string, c syscall.RawConn) error {
	if !xrayActive.Load() {
		return errXrayNotRunning
	}
	protected := false
	if err := c.Control(func(fd uintptr) { protected = xrayProtectFD(fd) }); err != nil {
		return err
	}
	if !protected {
		return errSocketNotProtected
	}
	return nil
}

// xrayListenerControl is registered with internet.RegisterListenerController
// (read only by Xray's DefaultListener, i.e. its inbounds' listeners — and
// the rewritten config has no inbound that listens). Xray only logs what a
// listener controller returns and binds the socket anyway, so a socket that
// cannot be protected is spoiled instead: dup3 puts /dev/null under its number,
// the bind that follows fails with ENOTSOCK, and the listen fails as a dial
// would. The number stays owned throughout, so no other thread's descriptor
// can be hit.
func xrayListenerControl(network, address string, c syscall.RawConn) error {
	var refused error
	if err := c.Control(func(fd uintptr) {
		if !xrayActive.Load() {
			refused = errXrayNotRunning
		} else if !xrayProtectListenerFD(fd) {
			refused = errSocketNotProtected
		}
		if refused != nil {
			spoilSocket(int(fd))
		}
	}); err != nil {
		return err
	}
	return refused
}

func spoilSocket(fd int) {
	null, err := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = unix.Shutdown(fd, unix.SHUT_RDWR)
		return
	}
	_ = unix.Dup3(null, fd, unix.O_CLOEXEC)
	_ = unix.Close(null)
}

// xraySystemDialer stands in front of Xray's default system dialer to resolve
// a domain destination itself. Left to Xray, a domain goes to Go's resolver,
// which on Android is getaddrinfo through netd — and netd asks the default
// network of this app, which is our own VPN: the query enters the TUN, Xray
// routes it, and if it goes out through the proxy whose server name is the
// very name being resolved, nothing ever answers. This dialer resolves over
// protected sockets on the physical network instead (xrayLookup) and hands the
// default dialer an address, so internet.Controllers (xrayDialerControl) still
// run on every socket.
//
// Xray reaches it only for a domain it did not resolve itself: an outbound
// with a domainStrategy, or a sniffed destination under routing's
// domainStrategy, comes here as an IP already.
type xraySystemDialer struct {
	inner internet.SystemDialer
}

func (d xraySystemDialer) Dial(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	if dest.Address == nil || !dest.Address.Family().IsDomain() {
		return d.inner.Dial(ctx, src, dest, sockopt)
	}
	if host := dest.Address.Domain(); xrayServers.Has(host) {
		return d.dialServer(ctx, src, dest, sockopt, host)
	}
	ips, err := xrayLookup(ctx, dest.Address.Domain())
	if err != nil {
		return nil, err
	}
	// UDP "dials" never fail, so only the first address is ever tried for
	// it; for TCP a few, IPv4 first, in case the network has no IPv6 route.
	tries := 1
	if dest.Network == xnet.Network_TCP {
		tries = min(len(ips), 4)
	}
	var lastErr error
	for _, ip := range ips[:tries] {
		d2 := dest
		d2.Address = xnet.IPAddress(ip.AsSlice())
		conn, err := d.inner.Dial(ctx, src, d2, sockopt)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (d xraySystemDialer) DestIpAddress() net.IP { return d.inner.DestIpAddress() }

// xrayServerAttemptTimeout bounds one connect to one of the server's addresses
// while others are left to try: a whitelist drops the SYN of an address it
// does not list, and Xray's own dial budget would go to that one alone.
var xrayServerAttemptTimeout = 5 * time.Second

// dialServer dials one of the server's own names (xrayServers): DoH first,
// the network's DNS when DoH gives nothing, the address that answered last
// tried first. The name only picks the address; Xray keeps it for the TLS
// server name and the XHTTP host, so nothing about the connection changes but
// where the SYN goes.
func (d xraySystemDialer) dialServer(ctx context.Context, src xnet.Address, dest xnet.Destination, sockopt *internet.SocketConfig, host string) (net.Conn, error) {
	ips, source, fresh, err := xrayServers.Resolve(ctx, host)
	if err != nil {
		// Neither the name nor the resolvers' answers: the error names neither.
		xrayErrorLog("server address: %v", err)
		return nil, err
	}
	if fresh {
		// Once per answer, not per dial; counts only — the journal keeps
		// neither the server's name nor its addresses.
		xrayLog("server address: %d from %s (server names via %s)", len(ips), source, xrayServerMode().String())
	}
	tries := 1
	if dest.Network == xnet.Network_TCP {
		tries = min(len(ips), 4)
	}
	var lastErr error
	for i, ip := range ips[:tries] {
		d2 := dest
		d2.Address = xnet.IPAddress(ip.AsSlice())
		attempt, cancel := ctx, context.CancelFunc(func() {})
		if i < tries-1 {
			attempt, cancel = context.WithTimeout(ctx, xrayServerAttemptTimeout)
		}
		conn, err := d.inner.Dial(attempt, src, d2, sockopt)
		cancel()
		if err == nil {
			xrayServers.Good(host, ip)
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
		xrayServers.Bad(host, ip)
	}
	return nil, lastErr
}

// xrayServers knows the running config's server names and their addresses
// (xrayserver.Book): Reset at every start and stop.
var xrayServers = xrayserver.New(xrayDoHLookup, xraySystemLookup, xrayNetworkEpoch)

// xrayServerModeV is the start option server_dns, for the log line.
var xrayServerModeV atomic.Int32

func xrayServerMode() xrayserver.Mode { return xrayserver.Mode(xrayServerModeV.Load()) }

// xrayNetworkEpoch moves with every network event and resolver list change
// (networkStamp): what was learned about the server's addresses on one
// network is not carried to the next.
func xrayNetworkEpoch() string {
	st := currentNetworkStamp()
	return fmt.Sprintf("%d/%d/%d", st.current, st.leftAt.UnixNano(), st.dns)
}

// xrayDoHServers are the DoH servers of the TURN resolver's list (Yandex's
// first: it answers under the operators' whitelists, 2026-11), asked over
// protected sockets on the physical network.
var xrayDoHServers = []DNSServer{
	{Type: DNSDoH, IP: yandexIP, Domain: yandexDomain},
	{Type: DNSDoH, IP: googleIP, Domain: googleDomain},
}

// xrayDoHTimeout bounds one DoH resolution of a server name, both servers
// included.
var xrayDoHTimeout = 4 * time.Second

var errXrayDoH = errors.New("DoH gave no address")

// xrayDoHLookup asks the DoH servers, each next one joining after
// dnsHedgeDelay or as soon as one before it failed; the first answer wins.
func xrayDoHLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, xrayDoHTimeout)
	defer cancel()
	type answer struct {
		ips []string
		err error
	}
	answers := make(chan answer, len(xrayDoHServers))
	started, pending := 0, 0
	start := func() {
		s := xrayDoHServers[started]
		started++
		pending++
		go func() {
			ips, err := resolveDoHWithServer(ctx, host, s.IP, s.Domain)
			answers <- answer{ips, err}
		}()
	}
	start()
	hedge := time.NewTimer(dnsHedgeDelay)
	defer hedge.Stop()
	for pending > 0 {
		select {
		case a := <-answers:
			pending--
			var out []netip.Addr
			for _, s := range a.ips {
				if ip, err := netip.ParseAddr(s); err == nil {
					out = append(out, ip)
				}
			}
			if a.err == nil && len(out) > 0 {
				return out, nil
			}
			if started < len(xrayDoHServers) {
				start()
			}
		case <-hedge.C:
			if started < len(xrayDoHServers) {
				start()
				hedge.Reset(dnsHedgeDelay)
			}
		case <-ctx.Done():
			return nil, errXrayDoH
		}
	}
	return nil, errXrayDoH
}

// xraySystemLookup is xrayLookup (the physical network's own DNS servers):
// the fallback for a server name DoH gave nothing for.
func xraySystemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return xrayLookup(ctx, host)
}

// xrayLookupTimeout bounds one name resolution of xraySystemDialer.
var xrayLookupTimeout = 10 * time.Second

// xrayResolver is Go's own resolver (not netd's, see xraySystemDialer) over
// protected sockets to the physical network's DNS servers.
var xrayResolver = &net.Resolver{PreferGo: true, Dial: xrayResolverDial}

// errXrayLookup is what a failed resolution returns: Go's DNSError names the
// host, and for a direct destination that is a site the user opened, which
// Xray would print in its log.
var errXrayLookup = errors.New("cannot resolve the destination's name over the physical network")

func xrayLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, xrayLookupTimeout)
	defer cancel()
	addrs, err := xrayResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		var dnsErr *net.DNSError
		switch {
		case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			return nil, fmt.Errorf("%w: no such name", errXrayLookup)
		case errors.As(err, &dnsErr) && dnsErr.IsTimeout:
			return nil, fmt.Errorf("%w: timed out", errXrayLookup)
		}
		return nil, errXrayLookup
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	slices.SortStableFunc(addrs, func(a, b netip.Addr) int {
		switch {
		case a.Is4() && !b.Is4():
			return -1
		case !a.Is4() && b.Is4():
			return 1
		}
		return 0
	})
	return addrs, nil
}

// xrayResolverSlots maps the server addresses Go's resolver asks for to our
// servers by the order it first asks for them. On Android there is no
// /etc/resolv.conf, and Go falls back to 127.0.0.1:53 then [::1]:53: those
// become our first and second server.
var xrayResolverSlots struct {
	sync.Mutex
	order []string
}

func xrayResolverSlot(address string) int {
	xrayResolverSlots.Lock()
	defer xrayResolverSlots.Unlock()
	if i := slices.Index(xrayResolverSlots.order, address); i >= 0 {
		return i
	}
	if len(xrayResolverSlots.order) < 16 {
		xrayResolverSlots.order = append(xrayResolverSlots.order, address)
	}
	return len(xrayResolverSlots.order) - 1
}

// xrayDNSServers are the plain DNS servers of the TURN resolver's list: the
// physical network's (wgSetSystemDns, from wgSetNetwork), then the predefined
// public ones. Its DoH/DoT entries are left to it.
func xrayDNSServers() []string {
	var out []string
	for _, s := range activeDNSServers() {
		if s.Type == DNSPlain && s.IP != "" && !slices.Contains(out, s.IP) {
			out = append(out, s.IP)
		}
	}
	return out
}

func xrayResolverDial(ctx context.Context, network, address string) (net.Conn, error) {
	servers := xrayDNSServers()
	if len(servers) == 0 {
		return nil, errors.New("no DNS server known for the physical network")
	}
	server := servers[xrayResolverSlot(address)%len(servers)]
	d := net.Dialer{Timeout: 5 * time.Second, Control: xrayDialerControl}
	return d.DialContext(ctx, network, net.JoinHostPort(server, "53"))
}

// xrayInstallHooks registers the log handler, the socket controllers and the
// system dialer, once per process. They stay registered for good (Xray has no
// call to remove one): the controllers refuse every socket while no instance
// runs, and nothing but Xray reaches any of them.
func xrayInstallHooks() {
	xrayHooksOnce.Do(func() {
		creator := func(xlog.LogType, xlog.HandlerCreatorOptions) (clog.Handler, error) {
			return xrayLogHandler{}, nil
		}
		_ = xlog.RegisterHandlerCreator(xlog.LogType_Console, creator)
		// A log file in the app's sandbox would be a second journal the
		// redaction does not cover; EnforceLog drops the paths, and this
		// sends a path that got through to logcat as well.
		_ = xlog.RegisterHandlerCreator(xlog.LogType_File, creator)
		// Controllers first: RegisterDialerController refuses (though it
		// still appends) once the system dialer is not Xray's default one.
		_ = internet.RegisterDialerController(xrayDialerControl)
		_ = internet.RegisterListenerController(xrayListenerControl)
		// Innermost, xrayreset.Dialer records every socket for the sweeps
		// after a network change or a long sleep.
		internet.UseAlternativeSystemDialer(xraySystemDialer{inner: xrayreset.Dialer{Inner: &internet.DefaultSystemDialer{}}})
		xrayreset.SetLogger(func(line string) { xrayLog("%s", line) })
		xrayreset.SetActive(xrayActive.Load)
	})
}

// ── start, stop, status ──────────────────────────────────────────────────────

type xrayStartOptions struct {
	AssetDir string `json:"asset_dir"`
	LogLevel string `json:"log_level"`
	// ServerDNS is how the server's names are resolved: "doh" (the
	// default, also when absent) or "system", the network's DNS alone
	// (debug knob xraysrvdns=system, for benches).
	ServerDNS string `json:"server_dns"`
}

func xrayFail(code int, format string, args ...interface{}) int {
	msg := xrayRedact.Load().Redact(fmt.Sprintf(format, args...))
	xrayErrorLog("not started (%d): %s", code, msg)
	xraySetLastError(msg)
	return code
}

// xrayStart is wgXrayStart. The descriptor is ours from the first line, on
// every path: Java detached it from its ParcelFileDescriptor.
func xrayStart(tunFd int, config, options string) (code int) {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	defer func() {
		if tunFd >= 0 {
			_ = unix.Close(tunFd)
		}
	}()
	if xrayInst != nil {
		xrayLog("start refused: an instance is running already")
		return xrayStartAlreadyRunning
	}

	xrayRedact.Store(xrayconf.NewRedactor([]byte(config)))
	xrayInstallHooks()
	xrayStatus.Lock()
	xrayStatus.lastError = ""
	xrayStatus.Unlock()

	var opts xrayStartOptions
	if strings.TrimSpace(options) != "" {
		if err := json.Unmarshal([]byte(options), &opts); err != nil {
			return xrayFail(xrayStartConfigRejected, "start options are not a JSON object")
		}
	}
	cfg, err := xrayconf.EnforceLog([]byte(config), opts.LogLevel)
	if err != nil {
		return xrayFail(xrayStartConfigRejected, "%v", err)
	}
	sum, err := xrayconf.Summarize(cfg)
	if err != nil {
		return xrayFail(xrayStartConfigRejected, "%v", err)
	}
	if sum.TunTag == "" {
		// Without a tun inbound Xray would run beside the TUN, not on it,
		// and listen on whatever ports the config names: not a config from
		// wgXrayPrepare.
		return xrayFail(xrayStartConfigRejected, "config has no tun inbound")
	}

	// The server's names go to DoH (xrayServers); resolution starts now,
	// before Xray dials, so the first connection does not wait for it.
	hosts := xrayserver.Hosts(cfg)
	mode := xrayserver.ParseMode(opts.ServerDNS)
	xrayServerModeV.Store(int32(mode))
	xrayServers.Reset(hosts, mode)
	for _, h := range hosts {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*xrayDoHTimeout)
			defer cancel()
			if ips, source, fresh, err := xrayServers.Resolve(ctx, h); err == nil && fresh {
				xrayLog("server address: %d from %s (server names via %s)", len(ips), source, mode.String())
			}
		}()
	}
	xrayLog("server names: %d, resolved via %s", len(hosts), mode.String())

	if opts.AssetDir != "" {
		if err := os.MkdirAll(opts.AssetDir, 0o700); err != nil {
			return xrayFail(xrayStartFailed, "asset directory: %v", err)
		}
		// Read at config build time (geoip:/geosite: rules) and later by
		// the geodata app, so it is set before either.
		_ = os.Setenv(platform.AssetLocation, opts.AssetDir)
	}

	if tunFd < 0 {
		return xrayFail(xrayStartFailed, "no TUN descriptor")
	}
	// Xray's Android tun (proxy/tun/tun_android.go) sets the descriptor
	// non-blocking and closes it if that fails — closing a number that is
	// ours to close. Doing it first means its own call cannot fail on a
	// valid descriptor, so the one close stays the deferred one above.
	if err := unix.SetNonblock(tunFd, true); err != nil {
		return xrayFail(xrayStartFailed, "TUN descriptor: %v", err)
	}
	// Read by NewTun when the tun inbound starts; it works on an
	// F_DUPFD_CLOEXEC duplicate, so ours is closed once Start has returned.
	_ = os.Setenv(platform.TunFdKey, strconv.Itoa(tunFd))
	defer os.Unsetenv(platform.TunFdKey)

	xrayActive.Store(true)
	var inst *core.Instance
	defer func() {
		// A panic inside Xray would take the whole app (and a WireGuard
		// tunnel the user may switch back to) down with it.
		if r := recover(); r != nil {
			if inst != nil {
				_ = inst.Close()
			}
			xrayActive.Store(false)
			code = xrayFail(xrayStartFailed, "panic: %v", r)
		}
	}()

	pb, err := serial.LoadJSONConfig(bytes.NewReader(cfg))
	if err != nil {
		xrayActive.Store(false)
		return xrayFail(xrayStartConfigRejected, "%v", err)
	}
	inst, err = core.New(pb)
	if err != nil {
		inst = nil
		xrayActive.Store(false)
		return xrayFail(xrayStartConfigRejected, "%v", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		inst = nil
		xrayActive.Store(false)
		return xrayFail(xrayStartFailed, "%v", err)
	}

	var up, down stats.Counter
	if sm, ok := inst.GetFeature(stats.ManagerType()).(stats.Manager); ok {
		up = sm.GetCounter("inbound>>>" + sum.TunTag + ">>>traffic>>>uplink")
		down = sm.GetCounter("inbound>>>" + sum.TunTag + ">>>traffic>>>downlink")
	}
	if up == nil || down == nil {
		xrayLog("traffic counters unavailable: the config has no stats section or policy")
	}
	xrayInst = inst
	xrayStatus.Lock()
	xrayStatus.since = time.Now()
	xrayStatus.up, xrayStatus.down = up, down
	xrayStatus.Unlock()
	xrayLog("started: Xray %s, %d outbound(s), tun inbound %q, %d secret(s) masked in this log",
		core.Version(), sum.Outbounds, sum.TunTag, xrayRedact.Load().Count())
	// Servers behind a balancer are measured anew on another network.
	xrayreset.AttachServerChecks(pb, inst)
	// Closes Xray's connections after a long sleep (no wakelock in a VLESS
	// session): HTTP/2's health check would find them dead up to a minute
	// after wake.
	xrayreset.StartFreezeDetector()
	return xrayStartOK
}

// xrayStop is wgXrayStop: it returns once the instance is closed, its tun
// duplicate with it.
func xrayStop() {
	xrayMu.Lock()
	defer xrayMu.Unlock()
	if xrayInst == nil {
		return
	}
	xrayStatus.Lock()
	since, up, down := xrayStatus.since, counterValue(xrayStatus.up), counterValue(xrayStatus.down)
	xrayStatus.Unlock()

	xrayreset.StopFreezeDetector()
	xrayreset.DetachServerChecks()
	err := xrayInst.Close()
	xrayInst = nil
	xrayActive.Store(false)
	xrayServers.Reset(nil, xrayServerMode())
	// What XHTTP keeps open past the instance, to the server just left.
	closed := xrayreset.CloseAll()

	xrayStatus.Lock()
	xrayStatus.since = time.Time{}
	xrayStatus.up, xrayStatus.down = nil, nil
	xrayStatus.Unlock()
	if err != nil {
		xrayErrorLog("stopped after %s with a close error: %v; closed %d connection(s) left open", time.Since(since).Round(time.Second), err, closed)
	} else {
		xrayLog("stopped after %s: up %d B, down %d B; closed %d connection(s) left open", time.Since(since).Round(time.Second), up, down, closed)
	}
}

func counterValue(c stats.Counter) int64 {
	if c == nil {
		return 0
	}
	return c.Value()
}

type xrayStatusJSON struct {
	Running   bool   `json:"running"`
	SinceMs   int64  `json:"since_ms"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
	LastError string `json:"last_error"`
	Version   string `json:"version"`
}

func xrayStatusString() string {
	xrayStatus.Lock()
	st := xrayStatusJSON{
		Running:   !xrayStatus.since.IsZero(),
		UpBytes:   counterValue(xrayStatus.up),
		DownBytes: counterValue(xrayStatus.down),
		LastError: xrayStatus.lastError,
		Version:   core.Version(),
	}
	if st.Running {
		st.SinceMs = xrayStatus.since.UnixMilli()
	}
	xrayStatus.Unlock()
	b, _ := json.Marshal(st)
	return string(xrayconf.ASCIIJSON(b))
}

// ── JNI ──────────────────────────────────────────────────────────────────────

// wgXrayPrepare turns a subscription body into a runnable config
// (xrayconf.PrepareJSON); pure, no state. The caller frees the string.
//
//export wgXrayPrepare
func wgXrayPrepare(bodyC *C.char, index C.int, optionsC *C.char) *C.char {
	return C.CString(xrayconf.PrepareJSON(C.GoString(bodyC), int(index), C.GoString(optionsC)))
}

// wgXrayStart starts Xray on the TUN tunFd with a config from wgXrayPrepare;
// options JSON {asset_dir, log_level}. 0 running, -1 config rejected, -2 an
// instance runs already, -3 start failed. tunFd is closed on every path.
//
//export wgXrayStart
func wgXrayStart(tunFd C.int, configC *C.char, optionsC *C.char) C.int {
	return C.int(xrayStart(int(tunFd), xrayconf.JavaUTF8(C.GoString(configC)), C.GoString(optionsC)))
}

// wgXrayStop stops the instance, if any, and returns once it is closed.
//
//export wgXrayStop
func wgXrayStop() {
	xrayStop()
}

// wgXrayStatus is the instance's state as JSON; the caller frees the string.
//
//export wgXrayStatus
func wgXrayStatus() *C.char {
	return C.CString(xrayStatusString())
}
