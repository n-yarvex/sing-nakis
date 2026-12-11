# sing-nakis

Nakis for [sing](https://github.com/SagerNet/sing): a client and a service that speak the
[nakis](https://github.com/n-yarvex/nakis) wire protocol and plug into sing-box as an
outbound and an inbound.

```go
client, err := nakis.NewClient(nakis.ClientOptions{
	UUID:      uuid,
	Servers:   []M.Socksaddr{server},
	DialOut:   dial,
	Handshake: handshake,
	Transport: "nudp",
	Security:  "tls",
})
client.Start()
conn, err := client.DialContext(ctx, destination)
packetConn, err := client.ListenPacket(ctx, destination)
```

```go
service, err := nakis.NewService(nakis.ServiceOptions{
	Handler:   handler,
	Users:     []nakis.User{{Name: "sekai", UUID: uuid}},
	Handshake: handshake,
})
err = service.NewConnection(ctx, conn, source, onClose)
```

## Layout

- `nakis.go` — the public facade: only type aliases and `NewClient` / `NewService` / `ExportBinding`.
- `internal/nakis/` — client, service, wire, proof, UDP, mux glue and session helpers.
- `internal/ws/`, `internal/enc/` — the WebSocket adapter and the PSK security layer.
- `mux/` — tsumux; it is public because `ClientOptions.Mux` exposes `mux.Config`.

The facade keeps `github.com/n-yarvex/sing-nakis` source-compatible while the
implementation is no longer one flat directory.

## Transports

`ClientOptions.Transport` is `tcp`, `ws` or `nudp`.

- `tcp`: the original pool, race and single-session tunnel. UDP opens a separate NUDP
  tunnel automatically.
- `ws`: RFC 6455 over the TLS connection supplied by `Handshake`; everything runs on
  tsumux.
- `nudp`: tsumux directly. TCP and UDP both use mux streams.

`ClientOptions.Security` is `tls` or `enc`. `enc` is only allowed with `nudp`, and it
replaces `Handshake`: the client derives its X25519 keys from the UUID and speaks the
the enc session layer directly. TLS still uses the caller's `Handshake` and the
`nakis/bind` exporter.

`ClientOptions.Mux` tunes tsumux. Zero values use the nakis defaults.

## Server

The service accepts the magic `nudp.nakis.arpa` hello and turns the connection into a
tsumux server: kind 0 streams go to `NewConnectionEx`, kind 1 datagram streams go to
`NewPacketConnectionEx`. TCP tunnels keep the old one-session-per-connection path.

## Notes

* TLS is required for `tcp` and `ws`, and only the standard library stack works. The
  client proof is bound to the TLS exporter, so uTLS and Reality are rejected at
  initialisation.
* UDP no longer uses the old UoT record stream or the jitter queue. Each destination
  host gets a mux datagram stream and, on the server, its own UDP socket; replies carry
  the original host and port. This keeps two names that resolve to the same IP:port
  isolated, while one name keeps cone-NAT behaviour across ports.
* The server never dials anything itself: targets go through the router, so rules, DNS
  and private address policy are sing-box's.
* No client metadata, no fingerprintable defaults in the protocol.
* Zero values in the options mean the same defaults as nakis. Negative values turn a
  numeric knob off where that makes sense.

## Third-party code

`mux`, `ws` and `enc` are carried from nakis.

## Tests

`go test ./...` covers the packages; the client was also checked end to end against a
nakis server for tcp, ws, nudp(tls) and nudp(enc), TCP and UDP, including an 8 MiB
transfer.
