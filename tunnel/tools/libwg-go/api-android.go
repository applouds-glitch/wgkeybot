/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2022 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

package main

// #cgo android LDFLAGS: -llog
// #include <stdlib.h>
// #include <android/log.h>
import "C"

import (
	"fmt"
	"math"
	"net"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"

	"golang.zx2c4.com/wireguard/android/dnstun"
)

type AndroidLogger struct {
	level C.int
	tag   *C.char
}

func (l AndroidLogger) Printf(format string, args ...interface{}) {
	l.write(fmt.Sprintf(format, args...))
}

func (l AndroidLogger) write(msg string) {
	// The VK relay ends STUN reason phrases with a NUL, and pion's error text
	// carries it into the line; a C string ends there, and "(error 400: Bad
	// Request)" logged as "(error 400: Bad Request". Only this line is cut on
	// Android (logcat takes lines one by one), but the tail is the diagnosis.
	msg = strings.ReplaceAll(msg, "\x00", "")
	// The API's mirror is masked in the source (dnstun.BuiltinMirror), and the
	// journal export would hand it out: a lookup or a dial of it names it
	// (seen on the Pixel, 2026-12-05: "[DNS] Trying server 0 … for <host>").
	msg = dnstun.RedactMirror(msg)
	s := C.CString(msg)
	defer C.free(unsafe.Pointer(s))
	C.__android_log_write(l.level, l.tag, s)
}

type TunnelHandle struct {
	device          *device.Device
	uapi            net.Listener
	tag             *C.char
	keepaliveSender *wireGuardKeepaliveSender
	conflict        *peerConflict
}

var tunnelHandles map[int32]TunnelHandle

func init() {
	tunnelHandles = make(map[int32]TunnelHandle)
	signals := make(chan os.Signal)
	signal.Notify(signals, unix.SIGUSR2)
	go func() {
		buf := make([]byte, os.Getpagesize())
		tag := C.CString("WireGuard/GoBackend/Stacktrace")
		for {
			select {
			case <-signals:
				n := runtime.Stack(buf, true)
				if n == len(buf) {
					n--
				}
				buf[n] = 0
				s := C.CString(string(buf[:n]))
				C.__android_log_write(C.ANDROID_LOG_ERROR, tag, s)
				C.free(unsafe.Pointer(s))
			}
		}
	}()
}

//export wgTurnOn
func wgTurnOn(interfaceName string, tunFd int32, settings string) int32 {
	tag := C.CString("WireGuard/GoBackend/" + interfaceName)
	thinned := newWGLogThinner(
		AndroidLogger{level: C.ANDROID_LOG_DEBUG, tag: tag}.write,
		AndroidLogger{level: C.ANDROID_LOG_ERROR, tag: tag}.write,
	)
	// Before the device exists, so its first handshake lines are read too.
	thinned.watch = newPeerConflict(turnLog)
	logger := &device.Logger{Verbosef: thinned.Verbosef, Errorf: thinned.Errorf}

	tun, name, err := tun.CreateUnmonitoredTUNFromFD(int(tunFd))
	if err != nil {
		unix.Close(int(tunFd))
		logger.Errorf("CreateUnmonitoredTUNFromFD: %v", err)
		return -1
	}

	// Tune the WRAP padding ceiling to the interface MTU (set by VpnService from
	// the config) so cover padding never inflates a near-full packet past path
	// MTU. Falls back to wrapDefaultMaxBody when the MTU can't be read.
	if mtu, err := tun.MTU(); err == nil {
		SetWrapMTU(mtu)
	}

	logger.Verbosef("Attaching to interface %v", name)
	device := device.NewDevice(tun, conn.NewStdNetBind(), logger)

	err = device.IpcSet(settings)
	if err != nil {
		unix.Close(int(tunFd))
		logger.Errorf("IpcSet: %v", err)
		return -1
	}
	device.DisableSomeRoamingForBrokenMobileSemantics()

	var uapi net.Listener

	uapiFile, err := ipc.UAPIOpen(name)
	if err != nil {
		logger.Errorf("UAPIOpen: %v", err)
	} else {
		uapi, err = ipc.UAPIListen(name, uapiFile)
		if err != nil {
			uapiFile.Close()
			logger.Errorf("UAPIListen: %v", err)
		} else {
			go func() {
				for {
					conn, err := uapi.Accept()
					if err != nil {
						return
					}
					go device.IpcHandle(conn)
				}
			}()
		}
	}

	// Before the device sends anything: the first initiation goes out below
	// (sendWireGuardKeepalive), and the uplink read loop may read it before
	// this function gets any further. The watch must see its index to know
	// the first session's packets for ours; without it every packet that came
	// down until the first rekey asked under the watch's lock (peer_conflict.go;
	// from the iOS port's audit, 2026-12-01).
	setActivePeerConflict(thinned.watch)
	err = device.Up()
	if err != nil {
		clearActivePeerConflict(thinned.watch)
		logger.Errorf("Unable to bring up device: %v", err)
		uapiFile.Close()
		device.Close()
		return -1
	}
	logger.Verbosef("Device started")

	var i int32
	for i = 0; i < math.MaxInt32; i++ {
		if _, exists := tunnelHandles[i]; !exists {
			break
		}
	}
	if i == math.MaxInt32 {
		clearActivePeerConflict(thinned.watch)
		logger.Errorf("Unable to find empty handle")
		uapiFile.Close()
		device.Close()
		return -1
	}
	// TURN uses this hook to enqueue one encrypted WireGuard keepalive in the
	// same 25s radio window as its per-stream STUN probes. The active TURN config
	// therefore leaves WireGuard's independent PersistentKeepalive disabled. The
	// one immediate call bootstraps the first handshake; waiting for the next
	// wall-clock grid could consume the caller's entire 25s handshake timeout.
	sendWireGuardKeepalive := newWireGuardKeepaliveSendFunc(device, settings)
	keepaliveSender := installWireGuardKeepaliveSender(sendWireGuardKeepalive)
	sendWireGuardKeepalive()
	tunnelHandles[i] = TunnelHandle{device: device, uapi: uapi, tag: tag, keepaliveSender: keepaliveSender, conflict: thinned.watch}
	noteTunnelUp(true)
	return i
}

//export wgTurnOff
func wgTurnOff(tunnelHandle int32) {
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return
	}
	delete(tunnelHandles, tunnelHandle)
	if len(tunnelHandles) == 0 {
		noteTunnelUp(false)
	}
	clearWireGuardKeepaliveSender(handle.keepaliveSender)
	clearActivePeerConflict(handle.conflict)
	if handle.uapi != nil {
		handle.uapi.Close()
	}
	handle.device.Close()
	if handle.tag != nil {
		C.free(unsafe.Pointer(handle.tag))
	}
}

//export wgGetSocketV4
func wgGetSocketV4(tunnelHandle int32) int32 {
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return -1
	}
	bind, _ := handle.device.Bind().(conn.PeekLookAtSocketFd)
	if bind == nil {
		return -1
	}
	fd, err := bind.PeekLookAtSocketFd4()
	if err != nil {
		return -1
	}
	return int32(fd)
}

//export wgGetSocketV6
func wgGetSocketV6(tunnelHandle int32) int32 {
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return -1
	}
	bind, _ := handle.device.Bind().(conn.PeekLookAtSocketFd)
	if bind == nil {
		return -1
	}
	fd, err := bind.PeekLookAtSocketFd6()
	if err != nil {
		return -1
	}
	return int32(fd)
}

//export wgGetConfig
func wgGetConfig(tunnelHandle int32) *C.char {
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return nil
	}
	settings, err := handle.device.IpcGet()
	if err != nil {
		return nil
	}
	return C.CString(settings)
}

//export wgVersion
func wgVersion() *C.char {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return C.CString("unknown")
	}
	for _, dep := range info.Deps {
		if dep.Path == "golang.zx2c4.com/wireguard" {
			parts := strings.Split(dep.Version, "-")
			if len(parts) == 3 && len(parts[2]) == 12 {
				return C.CString(parts[2][:7])
			}
			return C.CString(dep.Version)
		}
	}
	return C.CString("unknown")
}

func main() {}
