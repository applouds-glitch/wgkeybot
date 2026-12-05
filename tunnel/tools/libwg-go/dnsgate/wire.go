// Package dnsgate is the reserve connection's way through the DNS tunnel: the
// wire between the app (dnstun_transport.go in libwg-go) and the gate on the
// tunnel server's host (cmd/dnstun-gate), the flow window both ends keep, and
// the gate itself. One package for both ends, so that they cannot drift apart.
package dnsgate

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The wire between the app and the gate, inside one TCP stream that the DNS
// tunnel carries. Apps in the field speak it as released: a change must keep
// the gate answering the old form.
//
//	hello  (app → gate): "WGG1" | u8 n | target[n]   target: "IP:port", the TURN proxy server
//	answer (gate → app): u8 status                    StatusOK, or why not
//	frame  (both ways):  u16 n | u8 type | payload[n-1]
//
// A DATA frame is one datagram. An ACK frame carries, as a u64, how many bytes
// of DATA payload its sender has taken off this stream so far: what the other
// side's flow window (flow.go) counts as delivered. A frame type the reader
// does not know is skipped, so a new one can be added.
const (
	helloMagic   = "WGG1"
	maxTargetLen = 64

	StatusOK          byte = 0
	StatusMalformed   byte = 1
	StatusRefused     byte = 2
	StatusUnreachable byte = 3

	FrameData byte = 0
	FrameAck  byte = 1

	frameHeaderLen  = 3
	MaxFramePayload = 0xFFFF - 1
	ackPayloadLen   = 8
)

var ErrMalformed = errors.New("malformed")

func AppendHello(dst []byte, target string) ([]byte, error) {
	if len(target) == 0 || len(target) > maxTargetLen {
		return dst, fmt.Errorf("target of %d bytes", len(target))
	}
	dst = append(dst, helloMagic...)
	dst = append(dst, byte(len(target)))
	return append(dst, target...), nil
}

func ReadHello(r io.Reader) (string, error) {
	var head [len(helloMagic) + 1]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return "", err
	}
	if string(head[:len(helloMagic)]) != helloMagic {
		return "", fmt.Errorf("%w: no hello", ErrMalformed)
	}
	n := int(head[len(helloMagic)])
	if n == 0 || n > maxTargetLen {
		return "", fmt.Errorf("%w: target of %d bytes", ErrMalformed, n)
	}
	target := make([]byte, n)
	if _, err := io.ReadFull(r, target); err != nil {
		return "", err
	}
	return string(target), nil
}

func AppendFrame(dst []byte, typ byte, payload []byte) []byte {
	var head [frameHeaderLen]byte
	binary.BigEndian.PutUint16(head[:2], uint16(len(payload)+1))
	head[2] = typ
	return append(append(dst, head[:]...), payload...)
}

// ReadFrame reads one frame into buf, which must hold MaxFramePayload bytes;
// the payload returned is a slice of it.
func ReadFrame(r *bufio.Reader, buf []byte) (byte, []byte, error) {
	var head [frameHeaderLen]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(head[:2]))
	if n == 0 {
		return 0, nil, fmt.Errorf("%w: empty frame", ErrMalformed)
	}
	payload := buf[:n-1]
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return head[2], payload, nil
}

func AckPayload(total uint64) []byte {
	var b [ackPayloadLen]byte
	binary.BigEndian.PutUint64(b[:], total)
	return b[:]
}

func ParseAck(payload []byte) (uint64, error) {
	if len(payload) != ackPayloadLen {
		return 0, fmt.Errorf("%w: ack of %d bytes", ErrMalformed, len(payload))
	}
	return binary.BigEndian.Uint64(payload), nil
}
