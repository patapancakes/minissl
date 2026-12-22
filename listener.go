package minissl

import (
	"crypto/rsa"
	"net"

	_ "embed"

	"github.com/patapancakes/minissl/spoof"
)

func NewListener(addr string, host string, md5 bool) (*Listener, error) {
	cert, key := spoof.NewCertificate(host, md5)
	return NewListenerWithCertificates(addr, append([][]byte{cert}, spoof.IntermediateCerts[:]...), key)
}

func NewListenerWithCertificates(addr string, certs [][]byte, key *rsa.PrivateKey) (*Listener, error) {
	l, err := net.Listen("tcp", addr)
	return &Listener{Listener: l, certificates: certs, key: key}, err
}

type Listener struct {
	net.Listener

	certificates [][]byte // DER-encoded
	key          *rsa.PrivateKey
}

func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}

		conn := Conn{Conn: c, listener: l}

		err = conn.handshake()
		if err != nil {
			c.Close()
			continue
		}

		return &conn, err
	}
}
