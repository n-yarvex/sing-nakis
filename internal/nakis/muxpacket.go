package nakis

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"sync"
	"time"
	"errors"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/n-yarvex/sing-nakis/mux"
)

const muxFlowCap = 512

type packetItem struct {
	data []byte
	from M.Socksaddr
}

type muxFlow struct {
	host string
	st   *mux.Stream
}

type muxPacket struct {
	c    *Client
	link *muxLink

	recv chan packetItem
	done chan struct{}
	once sync.Once
	rd   *deadline
	wd   *deadline

	mu    sync.Mutex
	flows map[string]*muxFlow
}

func newMuxPacket(c *Client, link *muxLink) *muxPacket {
	return &muxPacket{
		c:     c,
		link:  link,
		recv:  make(chan packetItem, udpRecvCap),
		done:  make(chan struct{}),
		rd:    newDeadline(),
		wd:    newDeadline(),
		flows: make(map[string]*muxFlow),
	}
}

func (p *muxPacket) deliver(from M.Socksaddr, data []byte) {
	cp := GetBuf(len(data))
	copy(cp, data)
	select {
	case p.recv <- packetItem{data: cp, from: from}:
	default:
		PutBuf(cp)
	}
}

func (p *muxPacket) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case <-p.done:
		return M.Socksaddr{}, net.ErrClosed
	case <-p.rd.wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	default:
	}
	select {
	case item := <-p.recv:
		_, err := buffer.Write(item.data)
		PutBuf(item.data)
		return item.from, err
	case <-p.done:
		return M.Socksaddr{}, net.ErrClosed
	case <-p.rd.wait():
		return M.Socksaddr{}, os.ErrDeadlineExceeded
	}
}

func (p *muxPacket) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	select {
	case <-p.done:
		return net.ErrClosed
	case <-p.wd.wait():
		return os.ErrDeadlineExceeded
	default:
	}
	host := destination.AddrString()
	if host == "" || destination.Port == 0 {
		return errors.New("nakis: missing destination")
	}
	f, err := p.flow(host)
	if err != nil {
		return err
	}
	out := GetBuf(2 + buffer.Len())
	binary.BigEndian.PutUint16(out, destination.Port)
	copy(out[2:], buffer.Bytes())
	err = f.st.WriteDatagram(out)
	PutBuf(out)
	if err != nil {
		p.drop(f)
	}
	return err
}

func (p *muxPacket) flow(host string) (*muxFlow, error) {
	key := strings.ToLower(host)
	p.mu.Lock()
	defer p.mu.Unlock()
	if f := p.flows[key]; f != nil {
		return f, nil
	}
	if len(p.flows) >= muxFlowCap {
		for k, f := range p.flows {
			delete(p.flows, k)
			_ = f.st.Close()
			break
		}
	}
	st, err := p.link.open(p.c.ctx, mux.KindDatagram, host, 0)
	if err != nil {
		return nil, err
	}
	f := &muxFlow{host: host, st: st}
	p.flows[key] = f
	go p.read(f)
	return f, nil
}

func (p *muxPacket) read(f *muxFlow) {
	for {
		d, err := f.st.ReadDatagram()
		if err != nil {
			p.drop(f)
			return
		}
		if len(d) < 2 {
			continue
		}
		port := binary.BigEndian.Uint16(d[:2])
		p.deliver(M.ParseSocksaddrHostPort(f.host, port), d[2:])
	}
}

func (p *muxPacket) drop(f *muxFlow) {
	p.mu.Lock()
	if p.flows[strings.ToLower(f.host)] == f {
		delete(p.flows, strings.ToLower(f.host))
	}
	p.mu.Unlock()
	_ = f.st.Close()
}

func (p *muxPacket) ReadFrom(b []byte) (int, net.Addr, error) {
	buffer := buf.With(b)
	from, err := p.ReadPacket(buffer)
	if err != nil {
		return 0, nil, err
	}
	return buffer.Len(), from.UDPAddr(), nil
}

func (p *muxPacket) WriteTo(b []byte, addr net.Addr) (int, error) {
	if err := p.WritePacket(buf.As(append([]byte(nil), b...)), M.SocksaddrFromNet(addr)); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *muxPacket) LocalAddr() net.Addr { return duplexAddr("nakis-nudp") }

func (p *muxPacket) SetDeadline(t time.Time) error {
	p.rd.set(t)
	p.wd.set(t)
	return nil
}

func (p *muxPacket) SetReadDeadline(t time.Time) error {
	p.rd.set(t)
	return nil
}

func (p *muxPacket) SetWriteDeadline(t time.Time) error {
	p.wd.set(t)
	return nil
}

func (p *muxPacket) Close() error {
	p.once.Do(func() {
		close(p.done)
		p.mu.Lock()
		flows := make([]*muxFlow, 0, len(p.flows))
		for _, f := range p.flows {
			flows = append(flows, f)
		}
		p.flows = map[string]*muxFlow{}
		p.mu.Unlock()
		for _, f := range flows {
			_ = f.st.Close()
		}
	})
	return nil
}

func (c *Client) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if _, err := c.udpMux.session(ctx); err != nil {
		return nil, err
	}
	_ = destination
	return newMuxPacket(c, c.udpMux), nil
}
