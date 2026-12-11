package nakis

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/n-yarvex/sing-nakis/mux"
)

func (s *Service) serveNudp(ctx context.Context, mc *Tunnel, source M.Socksaddr) bool {
	if err := sendWithPad(mc, OKByte); err != nil {
		return false
	}
	sess := mux.Server(mc, s.muxCfg)
	defer sess.Close()
	for {
		st, err := sess.Accept()
		if err != nil {
			return false
		}
		go s.serveMuxStream(ctx, st, source)
	}
}

func (s *Service) serveMuxStream(ctx context.Context, st *mux.Stream, source M.Socksaddr) {
	defer func() {
		if r := recover(); r != nil {
			s.logger.Error("recovered from a crash in a mux stream: ", r)
			_ = st.Close()
		}
	}()
	a, err := parseStreamAddr(st.Addr())
	if err != nil {
		_ = st.Close()
		return
	}
	switch st.Kind() {
	case mux.KindStream:
		destination := M.ParseSocksaddrHostPort(a.host, a.port)
		s.opts.Handler.NewConnectionEx(ctx, st, source, destination, func(err error) {
			if err != nil {
				s.logger.DebugContext(ctx, "mux stream ended: ", err)
			}
			_ = st.Close()
		})
	case mux.KindDatagram:
		if s.opts.DisableUDP {
			_ = st.Close()
			return
		}
		pc := &muxStreamPacket{st: st, host: a.host}
		s.opts.Handler.NewPacketConnectionEx(ctx, pc, source, M.ParseSocksaddrHostPort(a.host, 0), func(error) {
			_ = pc.Close()
		})
	default:
		_ = st.Close()
	}
}

func parseStreamAddr(b []byte) (udpAddr, error) {
	if len(b) < 2 {
		return udpAddr{}, errMangled
	}
	r := bytes.NewReader(b[1:])
	a, err := readAddr(r, b[0])
	if err != nil {
		return a, err
	}
	if r.Len() != 0 {
		return a, errMangled
	}
	return a, nil
}

type muxStreamPacket struct {
	st   *mux.Stream
	host string
}

func (p *muxStreamPacket) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	for {
		d, err := p.st.ReadDatagram()
		if err != nil {
			return M.Socksaddr{}, err
		}
		if len(d) < 2 {
			continue
		}
		port := binary.BigEndian.Uint16(d[:2])
		_, err = buffer.Write(d[2:])
		return M.ParseSocksaddrHostPort(p.host, port), err
	}
}

func (p *muxStreamPacket) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	if destination.Port == 0 {
		return errMangled
	}
	out := GetBuf(2 + buffer.Len())
	binary.BigEndian.PutUint16(out, destination.Port)
	copy(out[2:], buffer.Bytes())
	err := p.st.WriteDatagram(out)
	PutBuf(out)
	return err
}

func (p *muxStreamPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	buffer := buf.With(b)
	from, err := p.ReadPacket(buffer)
	if err != nil {
		return 0, nil, err
	}
	return buffer.Len(), from.UDPAddr(), nil
}

func (p *muxStreamPacket) WriteTo(b []byte, addr net.Addr) (int, error) {
	if err := p.WritePacket(buf.As(append([]byte(nil), b...)), M.SocksaddrFromNet(addr)); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *muxStreamPacket) LocalAddr() net.Addr { return duplexAddr("nakis-nudp") }

func (p *muxStreamPacket) SetDeadline(t time.Time) error {
	if err := p.st.SetReadDeadline(t); err != nil {
		return err
	}
	return p.st.SetWriteDeadline(t)
}

func (p *muxStreamPacket) SetReadDeadline(t time.Time) error  { return p.st.SetReadDeadline(t) }
func (p *muxStreamPacket) SetWriteDeadline(t time.Time) error { return p.st.SetWriteDeadline(t) }

func (p *muxStreamPacket) Close() error { return p.st.Close() }

var _ net.PacketConn = (*muxStreamPacket)(nil)
