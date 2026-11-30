# Loopback sing-mux fixture

The fixture uses the plaintext TCP subset exercised by the app tests. It
accepts one physical VLESS connection and dials only the IPv4 loopback
origins created by the test. The VLESS reader covers IPv4 TCP requests
and the reserved sing-mux destination.

- [sing-box v1.14.0 dependencies](https://github.com/SagerNet/sing-box/blob/v1.14.0/go.mod)
  pin sing-mux v0.3.5 and sing-vmess at `3aed155119a1`.
- [VLESS request layout](https://github.com/SagerNet/sing-vmess/blob/3aed155119a1/vless/protocol.go)
  and its [address serializer](https://github.com/SagerNet/sing-vmess/blob/3aed155119a1/protocol.go#L94-L99)
  specify the no-addons TCP header and port-before-address ordering.
- [sing-mux protocol.go](https://github.com/SagerNet/sing-mux/blob/v0.3.5/protocol.go)
  supplies the reserved destination, protocol IDs, prefaces, stream
  request and response status. [padding.go](https://github.com/SagerNet/sing-mux/blob/v0.3.5/padding.go)
  supplies the big-endian lengths and 16-frame boundary in each direction.
- [SMUX frame.go](https://github.com/SagerNet/smux/blob/v1.5.50-sing-box-mod.1/frame.go)
  supplies the v1 commands and little-endian length and stream ID.
  [Yamux v0.1.2](https://github.com/hashicorp/yamux/blob/v0.1.2/spec.md)
  supplies the SYN, ACK and DATA vectors. The examples use a valid client
  stream ID of 1.
- [sing-mux h2mux.go](https://github.com/SagerNet/sing-mux/blob/v0.3.5/h2mux.go)
  supplies the CONNECT-to-localhost exchange and response flush behavior.
  [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html#section-3.4)
  and [RFC 7541 Appendix A](https://www.rfc-editor.org/rfc/rfc7541.html#appendix-A)
  supply the HTTP/2 preface, frame layout and indexed 200 response.

The fixed vectors are derived from those sources. The SMUX peer and
sing-mux padding implementation are test-owned. Yamux and HTTP/2 use
the same Rust wire libraries as the application, with raw exchange tests
for the pinned frames. Live interoperability with Go implementations,
UDP, and other protocol modes still need separate validation.
