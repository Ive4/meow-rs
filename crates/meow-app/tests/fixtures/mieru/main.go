package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"

	mierucommon "github.com/enfein/mieru/v3/apis/common"
	"github.com/enfein/mieru/v3/apis/constant"
	"github.com/enfein/mieru/v3/apis/model"
	"github.com/enfein/mieru/v3/apis/server"
	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/enfein/mieru/v3/pkg/common"
	"google.golang.org/protobuf/proto"
)

const username = "meow-loopback"
const password = "mieru-loopback-password"

type listeners struct {
	ready chan struct{}
	log   *os.File
}

type countedListener struct {
	net.Listener
	log *os.File
}

func (l countedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		_, _ = fmt.Fprintln(l.log, "tcp underlay")
	}
	return conn, err
}

func (l *listeners) Listen(ctx context.Context, network, addr string) (net.Listener, error) {
	var cfg net.ListenConfig
	listener, err := cfg.Listen(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	l.ready <- struct{}{}
	return countedListener{Listener: listener, log: l.log}, nil
}

func (l *listeners) ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	var cfg net.ListenConfig
	conn, err := cfg.ListenPacket(ctx, network, addr)
	if err == nil {
		l.ready <- struct{}{}
	}
	return conn, err
}

func main() {
	port := flag.Int("port", 0, "Mieru TCP and UDP port")
	readiness := flag.Int("ready", 0, "readiness TCP port")
	dir := flag.String("dir", "", "fixture output directory")
	flag.Parse()
	if err := run(*port, *readiness, *dir); err != nil {
		log.Fatal(err)
	}
}

func run(port, readiness int, dir string) error {
	underlays, err := os.Create(filepath.Join(dir, "underlays.log"))
	if err != nil {
		return err
	}
	defer underlays.Close()
	transport := &listeners{ready: make(chan struct{}, 2), log: underlays}
	peer := server.NewServer()
	err = peer.Store(&server.ServerConfig{
		Config: &appctlpb.ServerConfig{
			ListenIPAddress: proto.String("127.0.0.1"),
			PortBindings: []*appctlpb.PortBinding{
				{Port: proto.Int32(int32(port)), Protocol: appctlpb.TransportProtocol_TCP.Enum()},
				{Port: proto.Int32(int32(port)), Protocol: appctlpb.TransportProtocol_UDP.Enum()},
			},
			Users: []*appctlpb.User{{Name: proto.String(username), Password: proto.String(password)}},
		},
		StreamListenerFactory: transport,
		PacketListenerFactory: transport,
	})
	if err != nil {
		return err
	}
	if err := peer.Start(); err != nil {
		return err
	}
	defer peer.Stop()

	for ready := 0; ready < 2; ready++ {
		select {
		case <-transport.ready:
		case <-time.After(5 * time.Second):
			return fmt.Errorf("Mieru transports did not start")
		}
	}
	status, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: readiness})
	if err != nil {
		return err
	}
	defer status.Close()
	go func() {
		for {
			conn, err := status.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	for {
		conn, req, err := peer.Accept()
		if err != nil {
			log.Print(err)
			continue
		}
		go forward(conn, req)
	}
}

func forward(conn net.Conn, req *model.Request) {
	defer conn.Close()
	if !req.DstAddr.IP.IsLoopback() {
		return
	}
	switch req.Command {
	case constant.Socks5ConnectCmd:
		dialer := net.Dialer{Timeout: 2 * time.Second}
		origin, err := dialer.Dial("tcp4", req.DstAddr.String())
		if err != nil {
			return
		}
		defer origin.Close()
		if acknowledge(conn) == nil {
			_ = common.BidiCopy(conn, origin)
		}
	case constant.Socks5UDPAssociateCmd:
		origin, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return
		}
		defer origin.Close()
		if acknowledge(conn) != nil {
			return
		}
		tunnel := mierucommon.NewUDPAssociateWrapper(mierucommon.NewPacketOverStreamTunnel(conn))
		relayUDP(tunnel, origin)
	}
}

func acknowledge(conn net.Conn) error {
	reply := model.Response{
		Reply:    constant.Socks5ReplySuccess,
		BindAddr: model.AddrSpec{IP: net.IPv4(127, 0, 0, 1)},
	}
	return reply.WriteToSocks5(conn)
}

func relayUDP(tunnel net.PacketConn, origin *net.UDPConn) {
	buf := make([]byte, 8192)
	for {
		n, addr, err := tunnel.ReadFrom(buf)
		if err != nil {
			return
		}
		if !addr.(*net.UDPAddr).IP.IsLoopback() {
			return
		}
		if _, err := origin.WriteTo(buf[:n], addr); err != nil {
			return
		}
		_ = origin.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, addr, err = origin.ReadFrom(buf)
		if err != nil {
			return
		}
		if _, err := tunnel.WriteTo(buf[:n], addr); err != nil {
			return
		}
	}
}
