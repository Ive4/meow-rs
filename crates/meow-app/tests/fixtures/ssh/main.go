package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/metacubex/ssh"
)

const username = "loopback"
const password = "ssh-loopback-password"
const passphrase = "ssh-loopback-key-passphrase"

func main() {
	port := flag.Int("port", 0, "loopback listen port")
	dir := flag.String("dir", "", "fixture output directory")
	flag.Parse()
	if err := serve(*port, *dir); err != nil {
		log.Fatal(err)
	}
}

func serve(port int, dir string) error {
	_, hostPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	clientPublic, clientPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	hostKey, err := ssh.NewSignerFromKey(hostPrivate)
	if err != nil {
		return err
	}
	clientPub, err := ssh.NewPublicKey(clientPublic)
	if err != nil {
		return err
	}
	privateKey, err := ssh.MarshalPrivateKeyWithPassphrase(clientPrivate, "meow fixture", []byte(passphrase))
	if err != nil {
		return err
	}
	rsaHost, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	rsaHostKey, err := ssh.NewSignerFromKey(rsaHost)
	if err != nil {
		return err
	}
	rsaClient, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	rsaClientPub, err := ssh.NewPublicKey(&rsaClient.PublicKey)
	if err != nil {
		return err
	}
	rsaClientKey, err := ssh.MarshalPrivateKey(rsaClient, "meow RSA fixture")
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		"host.pub":       ssh.MarshalAuthorizedKey(hostKey.PublicKey()),
		"client.pub":     ssh.MarshalAuthorizedKey(clientPub),
		"client.key":     pem.EncodeToMemory(privateKey),
		"rsa-host.pub":   ssh.MarshalAuthorizedKey(rsaHostKey.PublicKey()),
		"rsa-client.key": pem.EncodeToMemory(rsaClientKey),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			return err
		}
	}
	sessions, err := os.Create(filepath.Join(dir, "sessions.log"))
	if err != nil {
		return err
	}
	defer sessions.Close()

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, supplied []byte) (*ssh.Permissions, error) {
			if conn.User() != username || !bytes.Equal(supplied, []byte(password)) {
				return nil, errors.New("credentials rejected")
			}
			return nil, nil
		},
		PublicKeyCallback: func(conn ssh.ConnMetadata, supplied ssh.PublicKey) (*ssh.Permissions, error) {
			offered := supplied.Marshal()
			known := bytes.Equal(offered, clientPub.Marshal()) || bytes.Equal(offered, rsaClientPub.Marshal())
			if conn.User() != username || !known {
				return nil, errors.New("public key rejected")
			}
			return nil, nil
		},
	}
	cfg.AddHostKey(hostKey)
	cfg.AddHostKey(rsaHostKey)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return err
	}
	defer listener.Close()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go handle(conn, cfg, sessions)
	}
}

func handle(conn net.Conn, cfg *ssh.ServerConfig, sessions *os.File) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	server, incoming, requests, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer server.Close()
	_ = conn.SetDeadline(time.Time{})
	_, _ = fmt.Fprintln(sessions, "authenticated")
	go ssh.DiscardRequests(requests)
	for request := range incoming {
		go forward(request)
	}
}

func forward(request ssh.NewChannel) {
	var dst struct {
		Target     string
		Port       uint32
		Originator string
		OriginPort uint32
	}
	if request.ChannelType() != "direct-tcpip" ||
		ssh.Unmarshal(request.ExtraData(), &dst) != nil ||
		dst.Target != "127.0.0.1" || dst.Port == 0 || dst.Port > 65535 {
		_ = request.Reject(ssh.Prohibited, "fixture accepts loopback direct-tcpip only")
		return
	}
	origin, err := net.DialTimeout("tcp4", net.JoinHostPort(dst.Target, strconv.FormatUint(uint64(dst.Port), 10)), 2*time.Second)
	if err != nil {
		_ = request.Reject(ssh.ConnectionFailed, "origin dial failed")
		return
	}
	defer origin.Close()
	channel, requests, err := request.Accept()
	if err != nil {
		return
	}
	defer channel.Close()
	go ssh.DiscardRequests(requests)
	uploaded := make(chan struct{})
	go func() {
		defer close(uploaded)
		_, _ = io.Copy(origin, channel)
		_ = origin.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(channel, origin)
	_ = channel.CloseWrite()
	<-uploaded
}
