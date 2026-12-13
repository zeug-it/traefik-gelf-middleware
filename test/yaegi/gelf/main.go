// Command gelf is the load test's GELF listener. UDP on 127.0.0.1:12201 joins GELF chunks and
// unpacks gzip; TCP on the same port and TLS on 12202 split at null bytes. Every message becomes
// one line "{source port} {plain|chunked|tcp|tls} {plain|gzip} {message}" in /tmp/gelf.log.
// The TLS certificate is made at start; its CA is written to /tmp/gelf-ca.pem. A TCP message for
// GET /tcp/restart closes the TCP listener and its connection for two seconds.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"sync"
	"time"
)

var (
	mu  sync.Mutex
	out *os.File
)

func main() {
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12201})
	if err != nil {
		log.Fatal(err)
	}
	if out, err = os.Create("/tmp/gelf.log"); err != nil {
		log.Fatal(err)
	}
	go serveTCP(12201, nil, "tcp")
	go serveTCP(12202, serverTLS(), "tls")
	parts := map[string][][]byte{} // chunks by message id
	b := make([]byte, 65536)
	for {
		n, from, err := c.ReadFromUDP(b)
		if err != nil {
			log.Fatal(err)
		}
		msg := append([]byte(nil), b[:n]...)
		framing, encoding := "plain", "plain"
		if n > 12 && msg[0] == 0x1e && msg[1] == 0x0f {
			id, seq, count := string(msg[2:10]), int(msg[10]), int(msg[11])
			if parts[id] == nil {
				parts[id] = make([][]byte, count)
			}
			parts[id][seq] = msg[12:]
			if complete(parts[id]) {
				msg, framing = bytes.Join(parts[id], nil), "chunked"
				delete(parts, id)
			} else {
				continue
			}
		}
		if len(msg) > 2 && msg[0] == 0x1f && msg[1] == 0x8b {
			r, err := gzip.NewReader(bytes.NewReader(msg))
			if err != nil {
				log.Fatal(err)
			}
			if msg, err = io.ReadAll(r); err != nil {
				log.Fatal(err)
			}
			encoding = "gzip"
		}
		write(from.Port, framing, encoding, msg)
	}
}

func write(port int, framing, encoding string, msg []byte) {
	mu.Lock()
	defer mu.Unlock()
	if _, err := fmt.Fprintf(out, "%d %s %s %s\n", port, framing, encoding, msg); err != nil {
		log.Fatal(err)
	}
}

func complete(parts [][]byte) bool {
	for _, p := range parts {
		if p == nil {
			return false
		}
	}
	return true
}

func serveTCP(port int, config *tls.Config, framing string) {
	for {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			log.Fatal(err)
		}
		if config != nil {
			l = tls.NewListener(l, config)
		}
		for {
			c, err := l.Accept()
			if err != nil {
				break
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					msg, err := r.ReadBytes(0)
					if err != nil {
						return
					}
					msg = msg[:len(msg)-1]
					write(c.RemoteAddr().(*net.TCPAddr).Port, framing, "plain", msg)
					if bytes.Contains(msg, []byte(`"short_message":"GET /tcp/restart 200"`)) {
						_ = l.Close()
						return
					}
				}
			}()
		}
		time.Sleep(2 * time.Second)
	}
}

// serverTLS makes a CA and a certificate for gelf.test; nothing of it is stored but the CA.
func serverTLS() *tls.Config {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "gelf load test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		log.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "gelf.test"}, DNSNames: []string{"gelf.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, ca, &key.PublicKey, caKey)
	if err != nil {
		log.Fatal(err)
	}
	// Renamed into place, so Traefik never reads a partial file.
	if err := os.WriteFile("/tmp/gelf-ca.tmp", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil {
		log.Fatal(err)
	}
	if err := os.Rename("/tmp/gelf-ca.tmp", "/tmp/gelf-ca.pem"); err != nil {
		log.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}
