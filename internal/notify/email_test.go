package notify

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/gateway"
	"github.com/VasyliskG/KLIEN-SERVER-T03/internal/mailer"
)

type fakeSender struct{ sent []mailer.Message }

func (f *fakeSender) Send(m mailer.Message) error { f.sent = append(f.sent, m); return nil }
func (f *fakeSender) Addr() string                { return "fake:25" }

func incident(msg string) gateway.Incident {
	return gateway.Incident{
		Message:    msg,
		ReceivedAt: time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC),
		RemoteAddr: "127.0.0.1:50000",
		Client:     gateway.Identity{CommonName: "dispatcher-agent-01", SerialNumber: "123", Issuer: "MyRootCA"},
	}
}

func TestEmailNotify(t *testing.T) {
	s := &fakeSender{}
	e := &Email{Sender: s, To: "duty-engineer@internal.net"}
	if err := e.Notify(context.Background(), incident("CRITICAL_ERROR: db down")); err != nil {
		t.Fatal(err)
	}
	if len(s.sent) != 1 {
		t.Fatalf("sent = %d", len(s.sent))
	}
	m := s.sent[0]
	if m.To[0] != "duty-engineer@internal.net" {
		t.Errorf("to = %v", m.To)
	}
	for _, want := range []string{"CRITICAL_ERROR: db down", "CN=dispatcher-agent-01", "2026-12-04 10:00:00"} {
		if !strings.Contains(m.HTML, want) || !strings.Contains(m.Text, want) {
			t.Errorf("тіло листа не містить %q", want)
		}
	}
	if len(m.Attachments) != 1 || m.Attachments[0].Filename != ReportFilename {
		t.Fatalf("attachments = %+v", m.Attachments)
	}
	if !strings.Contains(string(m.Attachments[0].Data), "serial_number:         123") {
		t.Errorf("report:\n%s", m.Attachments[0].Data)
	}
}

func TestHTMLEscapesIncidentText(t *testing.T) {
	m, err := BuildMessage("a@b.c", incident(`<script>alert(1)</script>`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(m.HTML, "<script>") {
		t.Error("текст інциденту не екрановано в HTML")
	}
}
