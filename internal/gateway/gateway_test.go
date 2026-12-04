package gateway_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/gateway"
	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/pki"
)

// ---- тестова PKI у пам'яті ----

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T, cn string) *ca {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &ca{cert: cert, key: key, pool: pool}
}

func (c *ca) issue(t *testing.T, cn string, serial int64, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// ---- фейковий Notifier ----

type recorder struct {
	mu   sync.Mutex
	got  []gateway.Incident
	fail error
}

func (r *recorder) Notify(_ context.Context, inc gateway.Incident) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, inc)
	return r.fail
}

// ---- хелпери ----

func startServer(t *testing.T, root *ca, n gateway.Notifier) string {
	t.Helper()
	srvCert := root.issue(t, "localhost", 100, x509.ExtKeyUsageServerAuth)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &gateway.Server{
		TLSConfig: pki.ServerConfig(srvCert, root.pool),
		Notifier:  n,
		Logger:    log.New(io.Discard, "", 0),
		Timeout:   5 * time.Second,
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return ln.Addr().String()
}

// exchange підключається, надсилає msg і повертає відповідь сервера.
func exchange(addr string, cfg *tls.Config, msg string) (string, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(msg + "\n")); err != nil {
		return "", err
	}
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(reply), nil
}

// ---- тести ----

func TestAuthorizedClientIsAudited(t *testing.T) {
	root := newCA(t, "TestRootCA")
	rec := &recorder{}
	addr := startServer(t, root, rec)

	clientCert := root.issue(t, "dispatcher-agent-01", 4242, x509.ExtKeyUsageClientAuth)
	reply, err := exchange(addr, pki.ClientConfig(clientCert, root.pool), "CRITICAL_ERROR: Database connection timeout on node-04")
	if err != nil {
		t.Fatal(err)
	}
	if reply != gateway.ReplyDispatched {
		t.Errorf("reply = %q", reply)
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.got) != 1 {
		t.Fatalf("notifications = %d", len(rec.got))
	}
	inc := rec.got[0]
	if inc.Client.CommonName != "dispatcher-agent-01" || inc.Client.SerialNumber != "4242" || inc.Client.Issuer != "TestRootCA" {
		t.Errorf("identity = %+v", inc.Client)
	}
	if inc.Message != "CRITICAL_ERROR: Database connection timeout on node-04" {
		t.Errorf("message = %q", inc.Message)
	}
	if inc.TLSVersion != tls.VersionTLS13 {
		t.Errorf("tls version = %x", inc.TLSVersion)
	}
}

func TestNotifierFailureIsReported(t *testing.T) {
	root := newCA(t, "TestRootCA")
	addr := startServer(t, root, &recorder{fail: errors.New("smtp down")})
	clientCert := root.issue(t, "dispatcher-agent-01", 7, x509.ExtKeyUsageClientAuth)

	reply, err := exchange(addr, pki.ClientConfig(clientCert, root.pool), "x")
	if err != nil {
		t.Fatal(err)
	}
	if reply != gateway.ReplyNotifyFail {
		t.Errorf("reply = %q", reply)
	}
}

func TestRejectedClients(t *testing.T) {
	root := newCA(t, "TestRootCA")
	rogue := newCA(t, "RogueCA")
	rec := &recorder{}
	addr := startServer(t, root, rec)

	cases := map[string]*tls.Config{
		"без сертифіката": {RootCAs: root.pool, MinVersion: tls.VersionTLS13},
		"сертифікат чужого CA": pki.ClientConfig(
			rogue.issue(t, "intruder-01", 666, x509.ExtKeyUsageClientAuth), root.pool),
		"сертифікат лише для serverAuth": pki.ClientConfig(
			root.issue(t, "wrong-usage", 9, x509.ExtKeyUsageServerAuth), root.pool),
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			reply, err := exchange(addr, cfg, "CRITICAL_ERROR: spoofed")
			if err == nil {
				t.Fatalf("очікувалась відмова, отримано відповідь %q", reply)
			}
		})
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.got) != 0 {
		t.Errorf("неавторизовані клієнти викликали Notifier %d раз(и)", len(rec.got))
	}
}

func TestServeRequiresClientAuth(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	s := &gateway.Server{TLSConfig: &tls.Config{}}
	if err := s.Serve(context.Background(), ln); err == nil {
		t.Fatal("Serve має відмовитися працювати без RequireAndVerifyClientCert")
	}
}
