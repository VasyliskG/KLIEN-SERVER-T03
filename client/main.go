// Агент диспетчеризації — mTLS-клієнт, що надсилає алерт на Secure Alert Gateway.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"flag"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/pki"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "адреса шлюзу")
	certs := flag.String("certs", "certs", "каталог із сертифікатами")
	certName := flag.String("cert", "client", "ім'я пари <name>.crt/<name>.key у каталозі certs")
	caName := flag.String("ca", "ca.crt", "довірений Root CA для перевірки сервера")
	forceCert := flag.Bool("force-cert", false, "надсилати сертифікат, навіть якщо його CA не входить до списку, оголошеного сервером (демо відхилення чужого CA)")
	msg := flag.String("msg", "CRITICAL_ERROR: Database connection timeout on node-04", "текст алерту")
	flag.Parse()

	logger := log.New(os.Stdout, "", 0)
	logger.Println("=== Агент диспетчеризації (mTLS Client) ===")

	cert, err := pki.LoadKeyPair(filepath.Join(*certs, *certName+".crt"), filepath.Join(*certs, *certName+".key"))
	if err != nil {
		logger.Fatalf("[КЛІЄНТ] %v", err)
	}
	logger.Printf("[КЛІЄНТ] Завантажено сертифікат клієнта: %s.crt (CN=%s)", *certName, cert.Leaf.Subject.CommonName)

	caPool, _, err := pki.LoadCAPool(filepath.Join(*certs, *caName))
	if err != nil {
		logger.Fatalf("[КЛІЄНТ] %v", err)
	}

	logger.Printf("[КЛІЄНТ] Підключення до шлюзу %s...", *addr)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := pki.ClientConfig(cert, caPool)
	if *forceCert {
		// За замовчуванням Go не надсилає сертифікат, якщо його видавець не входить
		// до certificate_authorities із CertificateRequest сервера.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &cert, nil }
	}
	dialer := &tls.Dialer{NetDialer: &net.Dialer{}, Config: cfg}
	raw, err := dialer.DialContext(ctx, "tcp", *addr)
	if err != nil {
		logger.Fatalf("[КЛІЄНТ] ❌ Помилка підключення/рукостискання: %v", err)
	}
	conn := raw.(*tls.Conn)
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	state := conn.ConnectionState()
	logger.Printf("[КЛІЄНТ] mTLS-рукостискання успішне. Використано протокол %s", pki.VersionName(state.Version))
	if len(state.PeerCertificates) > 0 {
		logger.Printf("[КЛІЄНТ] Сервер підтвердив особу: CN=%s (видавець %s)",
			state.PeerCertificates[0].Subject.CommonName, state.PeerCertificates[0].Issuer.CommonName)
	}

	logger.Printf("[КЛІЄНТ] Відправка алерту: %s", *msg)
	if _, err := conn.Write([]byte(*msg + "\n")); err != nil {
		logger.Fatalf("[КЛІЄНТ] ❌ Помилка відправки: %v", err)
	}

	// У TLS 1.3 сервер перевіряє сертифікат клієнта вже після того, як клієнт
	// вважає рукостискання завершеним; відмову клієнт побачить саме тут.
	reply, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && reply == "" {
		logger.Fatalf("[КЛІЄНТ] ❌ Сервер розірвав з'єднання (сертифікат клієнта відхилено?): %v", err)
	}
	logger.Printf("[КЛІЄНТ] Відповідь від сервера: %s", strings.TrimSpace(reply))
	logger.Println("[КЛІЄНТ] Сесію успішно завершено.")
}
