// Package mailer формує поштові повідомлення (plain text і MIME multipart
// з HTML та вкладеннями) і надсилає їх через net/smtp.
package mailer

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strings"
	"time"
)

// Config — параметри SMTP-сервера.
// Якщо Username порожній, лист надсилається без авторизації (Mailpit/MailHog).
type Config struct {
	Addr     string // host:port, напр. 127.0.0.1:1025 або smtp.gmail.com:587
	From     string // адреса відправника
	Username string
	Password string
}

// Attachment — файл, що додається до листа (кодується Base64).
type Attachment struct {
	Filename    string
	ContentType string
	Data        []byte
}

// Message — лист. Якщо HTML і Attachments порожні, формується простий text/plain лист.
type Message struct {
	To          []string
	Subject     string
	Text        string
	HTML        string
	Attachments []Attachment
}

// Mailer надсилає листи на SMTP-сервер.
type Mailer struct {
	cfg  Config
	send func(addr string, a smtp.Auth, from string, to []string, msg []byte) error
	now  func() time.Time
}

// New створює Mailer. Повертає помилку, якщо адреса відправника некоректна.
func New(cfg Config) (*Mailer, error) {
	if _, err := mail.ParseAddress(cfg.From); err != nil {
		return nil, fmt.Errorf("некоректна адреса відправника %q: %w", cfg.From, err)
	}
	if _, _, err := net.SplitHostPort(cfg.Addr); err != nil {
		return nil, fmt.Errorf("некоректна адреса SMTP %q: %w", cfg.Addr, err)
	}
	return &Mailer{cfg: cfg, send: smtp.SendMail, now: time.Now}, nil
}

// Addr повертає адресу SMTP-сервера.
func (m *Mailer) Addr() string { return m.cfg.Addr }

// SendPlain надсилає простий текстовий лист (рівень 2).
func (m *Mailer) SendPlain(to, subject, body string) error {
	return m.Send(Message{To: []string{to}, Subject: subject, Text: body})
}

// Send формує і надсилає лист. smtp.SendMail сам вмикає STARTTLS,
// якщо сервер його оголошує в EHLO.
func (m *Mailer) Send(msg Message) error {
	raw, err := Build(m.cfg.From, msg, m.now())
	if err != nil {
		return err
	}

	var auth smtp.Auth
	if m.cfg.Username != "" {
		host, _, _ := net.SplitHostPort(m.cfg.Addr)
		auth = smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, host)
	}
	if err := m.send(m.cfg.Addr, auth, m.cfg.From, msg.To, raw); err != nil {
		return fmt.Errorf("smtp %s: %w", m.cfg.Addr, err)
	}
	return nil
}

// Build збирає повний текст листа (заголовки + тіло) у форматі RFC 5322 / MIME.
func Build(from string, msg Message, date time.Time) ([]byte, error) {
	if err := validate(from, msg); err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	writeHeader(&buf, "From", from)
	writeHeader(&buf, "To", strings.Join(msg.To, ", "))
	writeHeader(&buf, "Subject", mime.QEncoding.Encode("UTF-8", msg.Subject))
	writeHeader(&buf, "Date", date.Format(time.RFC1123Z))
	writeHeader(&buf, "Message-ID", messageID(from))
	writeHeader(&buf, "MIME-Version", "1.0")

	if msg.HTML == "" && len(msg.Attachments) == 0 {
		writeHeader(&buf, "Content-Type", "text/plain; charset=UTF-8")
		writeHeader(&buf, "Content-Transfer-Encoding", "quoted-printable")
		buf.WriteString("\r\n")
		if err := writeQP(&buf, msg.Text); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	}

	// multipart/mixed
	//  ├─ multipart/alternative (text/plain + text/html)
	//  └─ attachment(s) у Base64
	mixed := multipart.NewWriter(&buf)
	writeHeader(&buf, "Content-Type", "multipart/mixed; boundary="+mixed.Boundary())
	buf.WriteString("\r\nThis is a multi-part message in MIME format.\r\n")

	if err := writeBody(mixed, msg); err != nil {
		return nil, err
	}
	for _, a := range msg.Attachments {
		if err := writeAttachment(mixed, a); err != nil {
			return nil, err
		}
	}
	if err := mixed.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func validate(from string, msg Message) error {
	if len(msg.To) == 0 {
		return errors.New("не вказано жодного отримувача")
	}
	for _, v := range append([]string{from, msg.Subject}, msg.To...) {
		if strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("заголовок містить символ переносу рядка: %q", v)
		}
	}
	for _, to := range msg.To {
		if _, err := mail.ParseAddress(to); err != nil {
			return fmt.Errorf("некоректна адреса отримувача %q: %w", to, err)
		}
	}
	return nil
}

func writeBody(mixed *multipart.Writer, msg Message) error {
	if msg.HTML == "" {
		return writeTextPart(mixed, "text/plain; charset=UTF-8", msg.Text)
	}
	if msg.Text == "" {
		return writeTextPart(mixed, "text/html; charset=UTF-8", msg.HTML)
	}

	var inner bytes.Buffer
	alt := multipart.NewWriter(&inner)
	if err := writeTextPart(alt, "text/plain; charset=UTF-8", msg.Text); err != nil {
		return err
	}
	if err := writeTextPart(alt, "text/html; charset=UTF-8", msg.HTML); err != nil {
		return err
	}
	if err := alt.Close(); err != nil {
		return err
	}

	w, err := mixed.CreatePart(textproto.MIMEHeader{
		"Content-Type": {"multipart/alternative; boundary=" + alt.Boundary()},
	})
	if err != nil {
		return err
	}
	_, err = w.Write(inner.Bytes())
	return err
}

func writeTextPart(mw *multipart.Writer, contentType, body string) error {
	w, err := mw.CreatePart(textproto.MIMEHeader{
		"Content-Type":              {contentType},
		"Content-Transfer-Encoding": {"quoted-printable"},
	})
	if err != nil {
		return err
	}
	return writeQP(w, body)
}

func writeAttachment(mw *multipart.Writer, a Attachment) error {
	mediaType, params := "application/octet-stream", map[string]string{}
	if a.ContentType != "" {
		mt, p, err := mime.ParseMediaType(a.ContentType)
		if err != nil {
			return fmt.Errorf("Content-Type вкладення %q: %w", a.ContentType, err)
		}
		mediaType, params = mt, p
	}
	params["name"] = a.Filename
	contentType := mime.FormatMediaType(mediaType, params)
	if contentType == "" {
		return fmt.Errorf("некоректне ім'я вкладення %q", a.Filename)
	}
	w, err := mw.CreatePart(textproto.MIMEHeader{
		"Content-Type":              {contentType},
		"Content-Transfer-Encoding": {"base64"},
		"Content-Disposition":       {mime.FormatMediaType("attachment", map[string]string{"filename": a.Filename})},
	})
	if err != nil {
		return err
	}
	return writeBase64Lines(w, a.Data)
}

// writeBase64Lines кодує дані в Base64 і розбиває на рядки по 76 символів (RFC 2045).
func writeBase64Lines(w io.Writer, data []byte) error {
	const lineLen = 76
	enc := base64.StdEncoding.EncodeToString(data)
	for len(enc) > 0 {
		n := min(lineLen, len(enc))
		if _, err := io.WriteString(w, enc[:n]+"\r\n"); err != nil {
			return err
		}
		enc = enc[n:]
	}
	return nil
}

func writeQP(w io.Writer, s string) error {
	qp := quotedprintable.NewWriter(w)
	if _, err := io.WriteString(qp, s); err != nil {
		return err
	}
	if err := qp.Close(); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\r\n")
	return err
}

func writeHeader(buf *bytes.Buffer, key, value string) {
	buf.WriteString(key + ": " + value + "\r\n")
}

func messageID(from string) string {
	domain := "localhost"
	if addr, err := mail.ParseAddress(from); err == nil {
		if at := strings.LastIndexByte(addr.Address, '@'); at >= 0 {
			domain = addr.Address[at+1:]
		}
	}
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "<" + hex.EncodeToString(b) + "@" + domain + ">"
}
