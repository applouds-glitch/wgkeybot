/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2026 WireGuard LLC. All Rights Reserved.
 */

package main

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// withXrayProtect makes the protect hooks answer ok and marks an instance as
// running (or not) for the length of a test.
func withXrayProtect(t *testing.T, active, ok bool) {
	t.Helper()
	prevFD, prevListener, prevActive := xrayProtectFD, xrayProtectListenerFD, xrayActive.Load()
	xrayProtectFD = func(uintptr) bool { return ok }
	xrayProtectListenerFD = func(uintptr) bool { return ok }
	xrayActive.Store(active)
	t.Cleanup(func() {
		xrayProtectFD, xrayProtectListenerFD = prevFD, prevListener
		xrayActive.Store(prevActive)
	})
}

func listenTCP(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return l.Addr().String()
}

// An Xray socket is protected while an instance runs, and refused when it
// cannot be or when none runs: unprotected, it would loop through the TUN.
func TestXrayDialerControl(t *testing.T) {
	addr := listenTCP(t)
	cases := []struct {
		name          string
		active, ok    bool
		wantErr       error
		wantConnected bool
	}{
		{"running, protected", true, true, nil, true},
		{"running, protect refused", true, false, errSocketNotProtected, false},
		{"no instance", false, true, errXrayNotRunning, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withXrayProtect(t, tc.active, tc.ok)
			d := net.Dialer{Control: xrayDialerControl}
			c, err := d.Dial("tcp", addr)
			if tc.wantConnected {
				if err != nil {
					t.Fatalf("dial: %v", err)
				}
				c.Close()
				return
			}
			if err == nil {
				c.Close()
				t.Fatal("dial went through")
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// Xray only logs what a listener controller returns; the socket must fail on
// its own, which the spoiled descriptor makes it do.
func TestXrayListenerControlSpoilsAnUnprotectedSocket(t *testing.T) {
	for _, tc := range []struct {
		name       string
		active, ok bool
		wantListen bool
	}{
		{"running, protected", true, true, true},
		{"running, protect refused", true, false, false},
		{"no instance", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withXrayProtect(t, tc.active, tc.ok)
			lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
				// What Xray's getControlFunc does: call the controller
				// and drop its error.
				_ = xrayListenerControl(network, address, c)
				return nil
			}}
			pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
			if tc.wantListen {
				if err != nil {
					t.Fatalf("listen: %v", err)
				}
				pc.Close()
				return
			}
			if err == nil {
				pc.Close()
				t.Fatal("an unprotected listener was bound")
			}
		})
	}
}

func fdOpen(fd int) bool {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	return err == nil
}

// Every refusal closes the descriptor (Java detached it) and says why in the
// status without quoting the config.
func TestXrayStartRefusalsCloseTheDescriptor(t *testing.T) {
	const secret = "b831381d-6324-4d53-ad4f-8cda48b30811"
	cases := []struct {
		name, config, options string
		want                  int
		wantErr               string
	}{
		{"not json", `{"outbounds":[` + secret, "", xrayStartConfigRejected, "not valid JSON"},
		{"bad options", `{"inbounds":[{"tag":"t","protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}`, "[", xrayStartConfigRejected, "start options"},
		{"no tun inbound", `{"inbounds":[{"tag":"s","protocol":"socks","port":1}],"outbounds":[{"protocol":"freedom"}]}`, "", xrayStartConfigRejected, "no tun inbound"},
		{"xray refuses", `{"inbounds":[{"tag":"t","protocol":"tun"}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"a.example","port":443,"users":[{"id":"` + secret + `x"}]}]}}]}`, "", xrayStartConfigRejected, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var p [2]int
			if err := unix.Pipe(p[:]); err != nil {
				t.Fatal(err)
			}
			defer unix.Close(p[1])
			if got := xrayStart(p[0], tc.config, tc.options); got != tc.want {
				t.Fatalf("xrayStart = %d, want %d", got, tc.want)
			}
			if fdOpen(p[0]) {
				unix.Close(p[0])
				t.Error("descriptor left open")
			}
			var st xrayStatusJSON
			if err := json.Unmarshal([]byte(xrayStatusString()), &st); err != nil {
				t.Fatal(err)
			}
			if st.Running || st.LastError == "" || !strings.Contains(st.LastError, tc.wantErr) {
				t.Errorf("status = %+v", st)
			}
			if strings.Contains(st.LastError, secret) || strings.Contains(st.LastError, "8cda48b30811") {
				t.Errorf("last_error quotes the config: %q", st.LastError)
			}
			if xrayActive.Load() {
				t.Error("sockets still protected after a refused start")
			}
		})
	}
}

func TestXrayStatusIdle(t *testing.T) {
	var st map[string]any
	if err := json.Unmarshal([]byte(xrayStatusString()), &st); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"running", "since_ms", "up_bytes", "down_bytes", "last_error", "version"} {
		if _, ok := st[k]; !ok {
			t.Errorf("status lacks %q", k)
		}
	}
	if st["running"] != false || st["since_ms"] != float64(0) || st["version"] == "" {
		t.Errorf("status = %v", st)
	}
	xrayStop() // idempotent with nothing running
}
