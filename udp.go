package nakis

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net/netip"
)

var errMangled = errors.New("nakis: malformed udp record")

type udpAddr struct {
	host string
	port uint16
}

func (a udpAddr) appendTo(b []byte) ([]byte, error) {
	if ip, err := netip.ParseAddr(a.host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			v := ip.As4()
			b = append(b, 1)
			b = append(b, v[:]...)
		} else {
			v := ip.As16()
			b = append(b, 4)
			b = append(b, v[:]...)
		}
	} else {
		if len(a.host) == 0 || len(a.host) > 255 {
			return nil, errMangled
		}
		b = append(b, 3, byte(len(a.host)))
		b = append(b, a.host...)
	}
	return binary.BigEndian.AppendUint16(b, a.port), nil
}

func readAddr(r io.Reader, atyp byte) (udpAddr, error) {
	var a udpAddr
	switch atyp {
	case 1, 4:
		raw := make([]byte, map[byte]int{1: 4, 4: 16}[atyp])
		if _, err := io.ReadFull(r, raw); err != nil {
			return a, err
		}
		ip, _ := netip.AddrFromSlice(raw)
		a.host = ip.String()
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return a, err
		}
		if n[0] == 0 {
			return a, errMangled
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(r, name); err != nil {
			return a, err
		}
		a.host = string(name)
	default:
		return a, errMangled
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return a, err
	}
	a.port = binary.BigEndian.Uint16(pb[:])
	return a, nil
}

func randBelow(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func sendWithPad(mc *Tunnel, payload []byte) error {
	wire := GetBuf(Headroom + len(payload))
	defer PutBuf(wire)
	copy(wire[Headroom:], payload)
	return mc.SendWirePad(wire, 4+randBelow(udpPadMax))
}
