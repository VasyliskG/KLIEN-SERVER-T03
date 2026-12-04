// Secure Alert Gateway — mTLS TCP-сервер, що приймає алерти лише від
// клієнтів із сертифікатом довіреного CA і пересилає їх email-ом через SMTP.
package main

import (
	"context"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/gateway"
	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/mailer"
	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/notify"
	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/pki"
)

func main() {
	addr := flag.String("addr", ":8443", "адреса mTLS-слухача")
	certs := flag.String("certs", "certs", "каталог із ca.crt, server.crt, server.key")
	smtpAddr := flag.String("smtp", envOr("SMTP_ADDR", "127.0.0.1:1025"), "адреса SMTP-сервера host:port")
	from := flag.String("from", envOr("SMTP_FROM", "alert-gateway@internal.net"), "адреса відправника")
	to := flag.String("to", envOr("ALERT_TO", "duty-engineer@internal.net"), "адреса чергового інженера")
	noMail := flag.Bool("no-mail", false, "не надсилати email (лише рівень 1)")
	flag.Parse()

	logger := log.New(os.Stdout, "", 0)
	_, smtpPort, _ := net.SplitHostPort(*smtpAddr)
	logger.Printf("=== Захищений шлюз критичних сповіщень (mTLS: %s, SMTP Target: %s) ===", *addr, smtpPort)

	caPath := filepath.Join(*certs, "ca.crt")
	caPool, n, err := pki.LoadCAPool(caPath)
	if err != nil {
		logger.Fatalf("[СЕРВЕР] %v", err)
	}
	logger.Printf("[СЕРВЕР] Пул CA завантажено: %s (%d сертифікат)", filepath.Base(caPath), n)

	cert, err := pki.LoadKeyPair(filepath.Join(*certs, "server.crt"), filepath.Join(*certs, "server.key"))
	if err != nil {
		logger.Fatalf("[СЕРВЕР] %v", err)
	}
	logger.Printf("[СЕРВЕР] Сертифікат сервера: CN=%s, SAN=%v %v", cert.Leaf.Subject.CommonName, cert.Leaf.DNSNames, cert.Leaf.IPAddresses)

	srv := &gateway.Server{
		TLSConfig: pki.ServerConfig(cert, caPool),
		Logger:    logger,
	}
	if !*noMail {
		m, err := mailer.New(mailer.Config{
			Addr:     *smtpAddr,
			From:     *from,
			Username: os.Getenv("SMTP_USER"), // для Gmail/зовнішнього SMTP (PlainAuth)
			Password: os.Getenv("SMTP_PASS"),
		})
		if err != nil {
			logger.Fatalf("[SMTP] %v", err)
		}
		srv.Notifier = &notify.Email{Sender: m, To: *to, Logger: logger}
	}

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		logger.Fatalf("[СЕРВЕР] %v", err)
	}
	logger.Printf("[СЕРВЕР] Слухач mTLS відкрито на порту %s", *addr)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.Serve(ctx, ln); err != nil {
		logger.Fatalf("[СЕРВЕР] %v", err)
	}
	logger.Printf("[СЕРВЕР] Зупинено.")
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
