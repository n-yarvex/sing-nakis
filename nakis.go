package nakis

import (
	"net"

	"github.com/n-yarvex/sing-nakis/internal/nakis"
	"github.com/n-yarvex/sing-nakis/mux"
)

type ClientOptions = nakis.ClientOptions
type Client = nakis.Client
type ServiceOptions = nakis.ServiceOptions
type Service = nakis.Service
type Handler = nakis.Handler
type User = nakis.User
type Range = nakis.Range
type PeerError = nakis.PeerError
type StaleError = nakis.StaleError
type Guard = nakis.Guard
type Tunnel = nakis.Tunnel
type Batcher = nakis.Batcher
type Box = nakis.Box
type Gate = nakis.Gate
type GateOptions = nakis.GateOptions
type MuxConfig = mux.Config

func NewClient(options ClientOptions) (*Client, error) {
	return nakis.NewClient(options)
}

func NewService(options ServiceOptions) (*Service, error) {
	return nakis.NewService(options)
}

func ExportBinding(conn net.Conn) ([]byte, error) {
	return nakis.ExportBinding(conn)
}
