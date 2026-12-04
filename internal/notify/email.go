// Package notify перетворює інцидент шлюзу на email-сповіщення:
// HTML-тіло зі статусом тривоги + вкладення incident_report.log (Base64).
package notify

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"log"
	"strings"
	"time"

	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/gateway"
	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/mailer"
	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/pki"
)

// ReportFilename — ім'я файлу вкладення зі звітом аудиту.
const ReportFilename = "incident_report.log"

const timeLayout = "2006-01-02 15:04:05 MST"

// Sender — те, що вміє надіслати лист (реалізує *mailer.Mailer).
type Sender interface {
	Send(msg mailer.Message) error
	Addr() string
}

// Email надсилає інцидент черговому інженеру.
type Email struct {
	Sender Sender
	To     string
	Logger *log.Logger
}

var _ gateway.Notifier = (*Email)(nil)

// Notify формує MIME-лист (HTML + text + вкладення) і надсилає його.
func (e *Email) Notify(_ context.Context, inc gateway.Incident) error {
	e.logf("[SMTP] Формування MIME-повідомлення (HTML + вкладення %s)...", ReportFilename)
	msg, err := BuildMessage(e.To, inc)
	if err != nil {
		return err
	}
	e.logf("[SMTP] Надсилання email на %s через %s...", e.To, e.Sender.Addr())
	if err := e.Sender.Send(msg); err != nil {
		return err
	}
	e.logf("[SMTP] ✅ Лист про аварію успішно доставлено до поштового шлюзу!")
	return nil
}

// BuildMessage будує лист для інциденту.
func BuildMessage(to string, inc gateway.Incident) (mailer.Message, error) {
	var html bytes.Buffer
	if err := htmlTmpl.Execute(&html, view(inc)); err != nil {
		return mailer.Message{}, fmt.Errorf("рендеринг HTML: %w", err)
	}
	return mailer.Message{
		To:      []string{to},
		Subject: fmt.Sprintf("[CRITICAL] Інцидент від %s: %s", inc.Client.CommonName, truncate(inc.Message, 60)),
		Text:    PlainText(inc),
		HTML:    html.String(),
		Attachments: []mailer.Attachment{{
			Filename:    ReportFilename,
			ContentType: "text/plain; charset=UTF-8",
			Data:        []byte(Report(inc)),
		}},
	}, nil
}

// PlainText — текстова версія сповіщення (рівень 2 / альтернатива HTML).
func PlainText(inc gateway.Incident) string {
	return fmt.Sprintf(
		"КРИТИЧНИЙ ІНЦИДЕНТ\r\n\r\n"+
			"Повідомлення: %s\r\n"+
			"Час реєстрації: %s\r\n"+
			"Запит надійшов від верифікованого пристрою [CN=%s]\r\n"+
			"Серійний номер сертифіката: %s\r\n"+
			"Адреса джерела: %s\r\n",
		inc.Message, inc.ReceivedAt.Format(timeLayout), inc.Client.CommonName,
		inc.Client.SerialNumber, inc.RemoteAddr)
}

// Report — вміст вкладення incident_report.log.
func Report(inc gateway.Incident) string {
	var b strings.Builder
	line := func(k, v string) { fmt.Fprintf(&b, "%-22s %s\n", k+":", v) }
	b.WriteString("==== SECURE ALERT GATEWAY — INCIDENT AUDIT REPORT ====\n")
	line("received_at", inc.ReceivedAt.Format(time.RFC3339Nano))
	line("severity", "CRITICAL")
	line("message", inc.Message)
	b.WriteString("\n---- transport ----\n")
	line("remote_addr", inc.RemoteAddr)
	line("tls_version", pki.VersionName(inc.TLSVersion))
	line("client_auth", "mTLS (RequireAndVerifyClientCert)")
	b.WriteString("\n---- client certificate (Zero Trust identity) ----\n")
	line("subject_cn", inc.Client.CommonName)
	line("serial_number", inc.Client.SerialNumber)
	line("issuer_cn", inc.Client.Issuer)
	line("not_before", inc.Client.NotBefore.UTC().Format(time.RFC3339))
	line("not_after", inc.Client.NotAfter.UTC().Format(time.RFC3339))
	line("verification", "OK — chain verified against trusted Root CA")
	b.WriteString("======================================================\n")
	return b.String()
}

type htmlView struct {
	Message, Time, CN, Serial, Issuer, Validity, Remote, TLS string
}

func view(inc gateway.Incident) htmlView {
	return htmlView{
		Message:  inc.Message,
		Time:     inc.ReceivedAt.Format(timeLayout),
		CN:       inc.Client.CommonName,
		Serial:   inc.Client.SerialNumber,
		Issuer:   inc.Client.Issuer,
		Validity: inc.Client.NotBefore.Format("2006-01-02") + " — " + inc.Client.NotAfter.Format("2006-01-02"),
		Remote:   inc.RemoteAddr,
		TLS:      pki.VersionName(inc.TLSVersion),
	}
}

// html/template екранує всі значення — текст інциденту від клієнта
// не може впровадити розмітку чи скрипти у лист.
var htmlTmpl = template.Must(template.New("alert").Parse(`<!DOCTYPE html>
<html lang="uk"><head><meta charset="UTF-8"><title>Critical alert</title></head>
<body style="margin:0;padding:24px;background:#f3f4f6;font-family:Arial,Helvetica,sans-serif;color:#111827">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:640px;margin:0 auto;background:#ffffff;border-radius:8px;overflow:hidden;border:1px solid #e5e7eb">
  <tr><td style="background:#b91c1c;color:#ffffff;padding:18px 24px">
    <span style="display:inline-block;width:14px;height:14px;border-radius:50%;background:#fecaca;border:3px solid #ffffff;vertical-align:middle"></span>
    <strong style="font-size:20px;vertical-align:middle;margin-left:8px">КРИТИЧНА ТРИВОГА</strong>
    <div style="font-size:13px;opacity:.9;margin-top:4px">Secure Alert Gateway · mTLS</div>
  </td></tr>
  <tr><td style="padding:20px 24px">
    <div style="background:#fef2f2;border-left:4px solid #dc2626;padding:12px 14px;font-family:Consolas,monospace;font-size:14px;color:#7f1d1d">{{.Message}}</div>
    <p style="margin:16px 0 8px">Запит надійшов від верифікованого пристрою <strong>[CN={{.CN}}]</strong>.</p>
    <table width="100%" cellpadding="8" cellspacing="0" style="border-collapse:collapse;font-size:14px">
      <tr style="background:#f9fafb"><td style="border:1px solid #e5e7eb;width:38%"><b>Статус</b></td><td style="border:1px solid #e5e7eb;color:#b91c1c"><b>● CRITICAL</b></td></tr>
      <tr><td style="border:1px solid #e5e7eb"><b>Час реєстрації</b></td><td style="border:1px solid #e5e7eb">{{.Time}}</td></tr>
      <tr style="background:#f9fafb"><td style="border:1px solid #e5e7eb"><b>Джерело події</b></td><td style="border:1px solid #e5e7eb">{{.Remote}}</td></tr>
      <tr><td style="border:1px solid #e5e7eb"><b>Ідентифікатор (CN)</b></td><td style="border:1px solid #e5e7eb">{{.CN}}</td></tr>
      <tr style="background:#f9fafb"><td style="border:1px solid #e5e7eb"><b>Серійний номер</b></td><td style="border:1px solid #e5e7eb;font-family:Consolas,monospace;word-break:break-all">{{.Serial}}</td></tr>
      <tr><td style="border:1px solid #e5e7eb"><b>Видавець (CA)</b></td><td style="border:1px solid #e5e7eb">{{.Issuer}}</td></tr>
      <tr style="background:#f9fafb"><td style="border:1px solid #e5e7eb"><b>Термін дії сертифіката</b></td><td style="border:1px solid #e5e7eb">{{.Validity}}</td></tr>
      <tr><td style="border:1px solid #e5e7eb"><b>Протокол</b></td><td style="border:1px solid #e5e7eb">{{.TLS}} · RequireAndVerifyClientCert</td></tr>
    </table>
    <p style="font-size:12px;color:#6b7280;margin-top:16px">Повний звіт аудиту — у вкладенні <code>incident_report.log</code>.</p>
  </td></tr>
</table>
</body></html>`))

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func (e *Email) logf(format string, args ...any) {
	if e.Logger != nil {
		e.Logger.Printf(format, args...)
	}
}
