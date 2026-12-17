// Test-only TLS server for CONTRACT.md §6.2 (post-quantum key exchange) and §6.3 (TLS 1.3 minimum).
//
// It accepts exactly ONE key-exchange group, chosen by -group (X25519MLKEM768 or x25519), so a
// handshake that completes proves the client offered that group. It speaks TLS 1.3 only, or, with
// -tls12, TLS 1.2 only, so a completed handshake there proves the client offered TLS 1.2. The PKI is generated in memory
// at start-up (an ECDSA P-384 CA and a localhost leaf under it); only the CA CERTIFICATE is written
// out, to -ca, for the client to trust through customCa. No private key ever touches the disk.
//
// Protocol on stdout, one line each:
//
//	LISTENING <port>          once, when the listener is ready
//	HANDSHAKE OK <alpn>       per completed handshake
//	HANDSHAKE FAIL <error>    per refused handshake
//
// After a handshake the connection is served as HTTP/2 or HTTP/1.1: a gRPC request (content-type
// application/grpc) is answered with grpc-status 12 (UNIMPLEMENTED), anything else with 200 "ok".
// Built and run by PostQuantumKexTest with the Go toolchain (Go 1.24 or newer); standard library only.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

var stdout sync.Mutex

func say(format string, args ...any) {
	stdout.Lock()
	defer stdout.Unlock()
	fmt.Printf(format+"\n", args...)
	os.Stdout.Sync()
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func main() {
	group := flag.String("group", "X25519MLKEM768", "the only key-exchange group accepted: X25519MLKEM768 or x25519")
	caPath := flag.String("ca", "", "where to write the CA certificate (PEM)")
	tls12 := flag.Bool("tls12", false, "speak TLS 1.2 only instead of TLS 1.3 only")
	flag.Parse()

	var curve tls.CurveID
	switch strings.ToLower(*group) {
	case "x25519mlkem768":
		curve = tls.X25519MLKEM768
	case "x25519":
		curve = tls.X25519
	default:
		must(fmt.Errorf("unknown group %q", *group))
	}

	notBefore := time.Now().Add(-time.Hour)
	notAfter := time.Now().Add(24 * time.Hour)

	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must(err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "axiam pq-kex test CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	must(err)
	caCert, err := x509.ParseCertificate(caDer)
	must(err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	must(err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDer, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	must(err)

	must(os.WriteFile(*caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDer}), 0o600))

	version := uint16(tls.VersionTLS13)
	if *tls12 {
		version = tls.VersionTLS12
	}
	cfg := &tls.Config{
		MinVersion:       version,
		MaxVersion:       version,
		CurvePreferences: []tls.CurveID{curve},
		Certificates:     []tls.Certificate{{Certificate: [][]byte{leafDer, caDer}, PrivateKey: leafKey}},
		NextProtos:       []string{"h2", "http/1.1"},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	must(err)

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
				w.Header().Set("Content-Type", "application/grpc")
				w.Header().Set("Grpc-Status", "12")
				w.Header().Set("Grpc-Message", "pq-kex test server")
				w.WriteHeader(http.StatusOK)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("ok"))
		}),
		ReadHeaderTimeout: 10 * time.Second,
	}
	say("LISTENING %d", ln.Addr().(*net.TCPAddr).Port)
	must(srv.Serve(handshakeFirst{ln}))
}

// handshakeFirst completes (and reports) each TLS handshake before http.Server sees the
// connection, so the outcome is printed whatever the client does next.
type handshakeFirst struct{ net.Listener }

func (l handshakeFirst) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		tc := c.(*tls.Conn)
		_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tc.Handshake(); err != nil {
			say("HANDSHAKE FAIL %s", strings.ReplaceAll(err.Error(), "\n", " "))
			_ = c.Close()
			continue
		}
		_ = tc.SetDeadline(time.Time{})
		say("HANDSHAKE OK %s", tc.ConnectionState().NegotiatedProtocol)
		return tc, nil
	}
}
