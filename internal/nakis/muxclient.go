package nakis

import (
	"context"
	"errors"
	"sync"

	"github.com/n-yarvex/sing-nakis/mux"
)

type muxLink struct {
	c *Client

	mu   sync.Mutex
	sess *mux.Session
}

func newMuxLink(c *Client) *muxLink { return &muxLink{c: c} }

func (l *muxLink) connect(ctx context.Context) (*mux.Session, error) {
	tun, err := l.c.racer.dialOne(ctx)
	if err != nil {
		return nil, err
	}
	hello, err := RequestBytes(nudpHost, 0)
	if err != nil {
		_ = tun.Close()
		return nil, err
	}
	first := append(MakeProof(l.c.racer.id, tun.bind), hello...)
	if err := tun.Send(nil, first); err != nil {
		_ = tun.Close()
		return nil, err
	}
	if err := tun.ReadReply(); err != nil {
		_ = tun.Close()
		return nil, err
	}
	return mux.Client(tun, l.c.racer.muxCfg), nil
}

func (l *muxLink) session(ctx context.Context) (*mux.Session, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sess != nil {
		select {
		case <-l.sess.Done():
			l.sess = nil
		default:
			return l.sess, nil
		}
	}
	sess, err := l.connect(ctx)
	if err != nil {
		return nil, err
	}
	l.sess = sess
	return sess, nil
}

func (l *muxLink) drop(sess *mux.Session) {
	l.mu.Lock()
	if l.sess == sess {
		l.sess = nil
	}
	l.mu.Unlock()
	_ = sess.Close()
}

func (l *muxLink) open(ctx context.Context, kind byte, host string, port uint16) (*mux.Stream, error) {
	addr, err := udpAddr{host: host, port: port}.appendTo(nil)
	if err != nil {
		return nil, err
	}
	var last error
	for range 2 {
		sess, err := l.session(ctx)
		if err != nil {
			return nil, err
		}
		st, err := sess.Open(kind, addr)
		if err == nil {
			return st, nil
		}
		last = err
		l.drop(sess)
		if ctx.Err() != nil {
			break
		}
	}
	if last == nil {
		last = errors.New("nakis: no mux session")
	}
	return nil, last
}

func (l *muxLink) close() {
	l.mu.Lock()
	if l.sess != nil {
		_ = l.sess.Close()
		l.sess = nil
	}
	l.mu.Unlock()
}
