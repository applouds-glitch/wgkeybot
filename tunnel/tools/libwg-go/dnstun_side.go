/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

// #include <stdlib.h>
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/android/dnstun"
	dnstunclient "golang.zx2c4.com/wireguard/android/dnstun/client"
	dnstunlogger "golang.zx2c4.com/wireguard/android/dnstun/logger"
)

// The DNS-tunnel side channel (dnstun/, MasterDnsVPN's client). It is for the
// few small requests to our own API that a whitelist would otherwise stop —
// the VK account the phone signs in with, so that it can mint TURN credentials
// itself once they run out. On 2026-11-11 the RTK whitelist reset TLS to the
// config API, while on 2026-12-03 the operator's own resolvers still reached
// foreign authoritative servers; a tunnel through them is what is left. It is
// no data path: a session takes tens of seconds and carries kilobytes.

func init() {
	dnstunclient.SocketControl = dnstunProtect
	dnstunlogger.ConsoleWriter = dnstunLogWriter{}
}

// dnstunProtect is the side channel's resolver sockets' protect. It runs with
// the tunnel up as often as down — before a first connect, from settings — so,
// as for the link check (withProtectIfService), a socket is protected and
// bound to the physical network only while a VpnService is registered: with
// none, protect() refuses, and there is no tunnel of ours for it to loop into.
// A registered service that refuses still fails the socket.
func dnstunProtect(network, address string, c syscall.RawConn) error {
	if !vpnServiceRegistered() {
		return nil
	}
	return protectControl(network, address, c)
}

// dnstunLogWriter puts the client's log lines into logcat, hence into the
// journal export: "2026/12/03 02:42:59 [MasterDnsVPN Client] [INFO] text"
// becomes "[DNS Tunnel] [INFO] text". The client never logs its key; it does
// log the domain and each resolver, which for the built-in tunnel become
// stand-ins (dnstun.RedactBuiltin), as masked here as in the source.
type dnstunLogWriter struct{}

func (dnstunLogWriter) Write(p []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
		if i := strings.Index(line, "] ["); i >= 0 {
			line = line[i+2:]
		}
		if line != "" {
			turnLog("[DNS Tunnel] %s", dnstun.RedactBuiltin(line))
		}
	}
	return len(p), nil
}

var dnstunSide = dnstun.NewSide()

// dnstunConfigJSON is the tunnel as the app describes it. With no domains the
// built-in server is taken (dnstun.WithBuiltin), and the built-in resolvers
// always follow the app's own: the app passes only the network's DNS servers.
type dnstunConfigJSON struct {
	Domains    []string `json:"domains"`
	Key        string   `json:"key"`
	Method     int      `json:"method"`
	Resolvers  []string `json:"resolvers"`
	Forward    bool     `json:"forward"`
	TicketFile string   `json:"ticket_file"`
	Transport  string   `json:"transport"`
	TimeoutMs  int      `json:"timeout_ms"`
}

type dnstunResult struct {
	Status    string `json:"status"` // "ok" or "error"
	Code      int    `json:"code,omitempty"`
	Body      string `json:"body,omitempty"`
	Transport string `json:"transport,omitempty"` // "udp" or "tcp": the session's
	Reason    string `json:"reason,omitempty"`    // "config", "no_session", "request"
	Message   string `json:"message,omitempty"`
}

func dnstunResultJSON(r dnstunResult) string {
	b, _ := json.Marshal(r)
	return string(b)
}

// withoutURL strips the request URL from err: net/http wraps its errors in a
// *url.Error that prints the whole URL, and the init URL carries the user's
// config token in its path.
func withoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

// dnstunGet is wgDnsTunnelGet on Go strings. The log names only the host and
// the outcome: the headers (Authorization) and the body (a config with its
// private key, a VK session) are secrets.
func dnstunGet(configJSON, target, headersJSON string) string {
	var cj dnstunConfigJSON
	if err := json.Unmarshal([]byte(configJSON), &cj); err != nil {
		return dnstunResultJSON(dnstunResult{Status: "error", Reason: "config", Message: "bad tunnel config"})
	}
	var headers map[string]string
	if strings.TrimSpace(headersJSON) != "" {
		if err := json.Unmarshal([]byte(headersJSON), &headers); err != nil {
			return dnstunResultJSON(dnstunResult{Status: "error", Reason: "config", Message: "bad headers"})
		}
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return dnstunResultJSON(dnstunResult{Status: "error", Reason: "config", Message: "bad url"})
	}
	cfg, err := dnstun.WithBuiltin(dnstun.Config{
		Domains:       cj.Domains,
		EncryptionKey: cj.Key,
		EncMethod:     cj.Method,
		Resolvers:     cj.Resolvers,
		Forward:       cj.Forward,
		TicketFile:    cj.TicketFile,
		Transport:     cj.Transport,
	})
	if err != nil {
		turnLog("[DNS Tunnel] %v", err)
		return dnstunResultJSON(dnstunResult{Status: "error", Reason: "config", Message: err.Error()})
	}
	ctx := context.Background()
	if cj.TimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(cj.TimeoutMs)*time.Millisecond)
		defer cancel()
	}

	start := time.Now()
	turnLog("[DNS Tunnel] GET %s via %d resolver(s)", u.Host, len(cfg.Resolvers))
	resp, err := dnstunSide.Get(ctx, cfg, target, headers)
	took := time.Since(start).Round(100 * time.Millisecond)
	if err != nil {
		reason := "request"
		switch {
		case errors.Is(err, dnstun.ErrConfig):
			reason = "config"
		case errors.Is(err, dnstun.ErrNotReady):
			reason = "no_session"
		}
		err = withoutURL(err)
		turnLog("[DNS Tunnel] GET %s failed after %s (%s): %v", u.Host, took, reason, err)
		return dnstunResultJSON(dnstunResult{Status: "error", Reason: reason, Message: err.Error()})
	}
	turnLog("[DNS Tunnel] GET %s: HTTP %d, %d bytes in %s over %s", u.Host, resp.Status, len(resp.Body), took, resp.Transport)
	return dnstunResultJSON(dnstunResult{Status: "ok", Code: resp.Status, Body: string(resp.Body), Transport: resp.Transport})
}

// wgDnsTunnelGet fetches urlC through the DNS tunnel configC describes (JSON:
// domains, key, method — all three absent for the built-in server —,
// resolvers: tried before the built-in ones, forward, ticket_file: the app's
// private file for TLS session tickets, transport: "udp", "tcp" or
// "auto"/absent for both at once, see dnstun.Config, timeout_ms: the whole
// call's bound) with the request headers headersC (a JSON object of strings,
// or ""; the API wants X-App-Version, and Authorization for a session), and
// returns JSON {status, code, body, transport, reason, message}; the caller
// frees the string. It raises the tunnel when there is none and keeps it 30 s
// for a follow-up request. Blocking for up to timeout_ms, or without it about
// three and a half minutes (session plus request): never on the main thread.
//
//export wgDnsTunnelGet
func wgDnsTunnelGet(configC, urlC, headersC *C.char) *C.char {
	return C.CString(dnstunGet(C.GoString(configC), C.GoString(urlC), C.GoString(headersC)))
}

// wgDnsTunnelClose takes the side channel's session down at once.
//
//export wgDnsTunnelClose
func wgDnsTunnelClose() {
	dnstunSide.Close()
}
