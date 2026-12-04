// Package gateway реалізує mTLS TCP-шлюз критичних сповіщень:
// приймає з'єднання лише від клієнтів із сертифікатом довіреного CA,
// проводить аудит особи клієнта (Zero Trust) і передає інцидент у Notifier.
package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/pki"
)

const (
	ReplyDispatched = "[SERVER]: ALERT PROCESSED AND DISPATCHED"
	ReplyVerified   = "[SERVER]: ALERT RECEIVED AND VERIFIED"
	ReplyNotifyFail = "[SERVER]: ALERT RECEIVED AND VERIFIED, NOTIFICATION FAILED"
	ReplyBadRequest = "[SERVER]: EMPTY OR INVALID ALERT"

	maxMessageSize = 4 << 10 // 4 KiB на одне повідомлення
)

// Identity — відомості з верифікованого клієнтського сертифіката.
type Identity struct {
	CommonName   string
	SerialNumber string
	Issuer       string
	NotBefore    time.Time
	NotAfter     time.Time
}

// String — короткий рядок для логів.
func (id Identity) String() string {
	return fmt.Sprintf("CN=%s, Серійний номер=%s, Видавець=%s, Дійсний до=%s",
		id.CommonName, id.SerialNumber, id.Issuer, id.NotAfter.Format("2006-01-02"))
}

// IdentityFromCert витягує ідентичність із сертифіката X.509.
func IdentityFromCert(c *x509.Certificate) Identity {
	return Identity{
		CommonName:   c.Subject.CommonName,
		SerialNumber: c.SerialNumber.String(),
		Issuer:       c.Issuer.CommonName,
		NotBefore:    c.NotBefore,
		NotAfter:     c.NotAfter,
	}
}

// Incident — подія, отримана від верифікованого клієнта.
type Incident struct {
	Message    string
	ReceivedAt time.Time
	RemoteAddr string
	TLSVersion uint16
	Client     Identity
}

// Notifier доставляє інцидент відповідальній службі (наприклад, email).
type Notifier interface {
	Notify(ctx context.Context, inc Incident) error
}

// Server — mTLS-шлюз.
type Server struct {
	TLSConfig *tls.Config
	Notifier  Notifier // може бути nil — тоді лише підтвердження клієнту
	Logger    *log.Logger
	Timeout   time.Duration // дедлайн на рукостискання + обмін, за замовчуванням 15с
	Now       func() time.Time

	wg sync.WaitGroup
}

// Serve приймає з'єднання з (звичайного TCP) listener, загортає їх у TLS
// і обробляє кожне в окремій горутині. Повертається після закриття listener
// або скасування ctx, дочекавшись завершення активних обробників.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if s.TLSConfig == nil || s.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
		return errors.New("gateway: потрібен tls.Config з ClientAuth = RequireAndVerifyClientCert")
	}
	tlsLn := tls.NewListener(ln, s.TLSConfig)

	stop := context.AfterFunc(ctx, func() { _ = tlsLn.Close() })
	defer stop()
	defer s.wg.Wait()

	for {
		conn, err := tlsLn.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			s.logf("[ПОМИЛКА] Accept: %v", err)
			continue
		}
		s.wg.Add(1)
		go func(c *tls.Conn) {
			defer s.wg.Done()
			s.handle(ctx, c)
		}(conn.(*tls.Conn))
	}
}

func (s *Server) handle(ctx context.Context, conn *tls.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr().String()

	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	_ = conn.SetDeadline(s.now().Add(timeout))

	// Явне рукостискання: тут сервер вимагає і перевіряє сертифікат клієнта.
	hsCtx, cancel := context.WithTimeout(ctx, timeout)
	err := conn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		s.logf("[ВІДХИЛЕНО] %s: TLS-рукостискання не пройдено: %v", remote, err)
		return
	}

	state := conn.ConnectionState()
	s.logf("[ПІДКЛЮЧЕННЯ] Встановлено TLS-з'єднання від %s (%s)", remote, pki.VersionName(state.Version))

	if len(state.PeerCertificates) == 0 { // за RequireAndVerifyClientCert неможливо, але перевіряємо
		s.logf("[ВІДХИЛЕНО] %s: відсутній клієнтський сертифікат", remote)
		return
	}
	id := IdentityFromCert(state.PeerCertificates[0])
	s.logf("[АУДИТ ZERO TRUST] Клієнт верифікований: %s", id)

	msg, err := readMessage(conn)
	if err != nil {
		s.logf("[ПОМИЛКА] %s: читання повідомлення: %v", remote, err)
		_ = writeLine(conn, ReplyBadRequest)
		return
	}
	s.logf("[ПОВІДОМЛЕННЯ] Отримано інцидент від [CN=%s]: %s", id.CommonName, msg)

	reply := ReplyVerified
	if s.Notifier != nil {
		inc := Incident{
			Message:    msg,
			ReceivedAt: s.now(),
			RemoteAddr: remote,
			TLSVersion: state.Version,
			Client:     id,
		}
		if err := s.Notifier.Notify(ctx, inc); err != nil {
			s.logf("[SMTP] ❌ Помилка надсилання сповіщення: %v", err)
			reply = ReplyNotifyFail
		} else {
			reply = ReplyDispatched
		}
	}

	if err := writeLine(conn, reply); err != nil {
		s.logf("[ПОМИЛКА] %s: відправка відповіді: %v", remote, err)
		return
	}
	s.logf("[ВІДПОВІДЬ] Клієнту надіслано статус: %s", reply)
}

// readMessage читає один рядок (до '\n' або EOF), не більше maxMessageSize байт.
func readMessage(r io.Reader) (string, error) {
	br := bufio.NewReader(io.LimitReader(r, maxMessageSize+1))
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if len(line) > maxMessageSize {
		return "", fmt.Errorf("повідомлення перевищує %d байт", maxMessageSize)
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", errors.New("порожнє повідомлення")
	}
	if strings.IndexFunc(line, func(r rune) bool { return (r < 0x20 && r != '\t') || r == 0x7f }) >= 0 {
		return "", errors.New("повідомлення містить керівні символи")
	}
	return line, nil
}

func writeLine(w io.Writer, s string) error {
	_, err := io.WriteString(w, s+"\n")
	return err
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) logf(format string, args ...any) {
	if s.Logger != nil {
		s.Logger.Printf(format, args...)
	}
}
