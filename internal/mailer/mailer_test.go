package mailer

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/smtp"
	"strings"
	"testing"
	"time"
)

var date = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

func TestBuildPlain(t *testing.T) {
	raw, err := Build("gw@internal.net", Message{
		To: []string{"duty-engineer@internal.net"}, Subject: "Тестове сповіщення", Text: "Текст листа",
	}, date)
	if err != nil {
		t.Fatal(err)
	}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	subj, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if subj != "Тестове сповіщення" {
		t.Errorf("subject = %q", subj)
	}
	if got := m.Header.Get("To"); got != "duty-engineer@internal.net" {
		t.Errorf("To = %q", got)
	}
	body, _ := io.ReadAll(quotedprintable.NewReader(m.Body))
	if strings.TrimSpace(string(body)) != "Текст листа" {
		t.Errorf("body = %q", body)
	}
}

func TestBuildMultipartWithAttachment(t *testing.T) {
	attachment := bytes.Repeat([]byte("incident line\n"), 20)
	raw, err := Build("gw@internal.net", Message{
		To: []string{"duty-engineer@internal.net"}, Subject: "alert",
		Text: "plain", HTML: "<b>html</b>",
		Attachments: []Attachment{{Filename: "incident_report.log", ContentType: "text/plain; charset=UTF-8", Data: attachment}},
	}, date)
	if err != nil {
		t.Fatal(err)
	}

	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	mt, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/mixed" || params["boundary"] == "" {
		t.Fatalf("content-type = %q, %v", mt, err)
	}

	mr := multipart.NewReader(m.Body, params["boundary"])
	// Частина 1: multipart/alternative з text і html
	p, err := mr.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	altType, altParams, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
	if altType != "multipart/alternative" {
		t.Fatalf("part1 = %q", altType)
	}
	ar := multipart.NewReader(p, altParams["boundary"])
	var types []string
	for {
		ap, err := ar.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		ct, _, _ := mime.ParseMediaType(ap.Header.Get("Content-Type"))
		types = append(types, ct)
	}
	if strings.Join(types, ",") != "text/plain,text/html" {
		t.Errorf("alternative parts = %v", types)
	}

	// Частина 2: вкладення Base64
	p, err = mr.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if p.FileName() != "incident_report.log" {
		t.Errorf("filename = %q", p.FileName())
	}
	attType, attParams, err := mime.ParseMediaType(p.Header.Get("Content-Type"))
	if err != nil || attType != "text/plain" || attParams["charset"] != "UTF-8" || attParams["name"] != "incident_report.log" {
		t.Errorf("attachment Content-Type = %q (%v)", p.Header.Get("Content-Type"), err)
	}
	if p.Header.Get("Content-Transfer-Encoding") != "base64" {
		t.Errorf("encoding = %q", p.Header.Get("Content-Transfer-Encoding"))
	}
	enc, _ := io.ReadAll(p)
	for _, line := range strings.Split(strings.TrimSpace(string(enc)), "\r\n") {
		if len(line) > 76 {
			t.Errorf("base64 line too long: %d", len(line))
		}
	}
	dec, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(enc), "\r\n", ""))
	if err != nil || !bytes.Equal(dec, attachment) {
		t.Errorf("attachment roundtrip failed: %v", err)
	}
	if _, err := mr.NextPart(); err != io.EOF {
		t.Errorf("expected end of message, got %v", err)
	}
}

func TestBuildRejectsHeaderInjection(t *testing.T) {
	_, err := Build("gw@internal.net", Message{
		To: []string{"a@b.c"}, Subject: "hi\r\nBcc: victim@x.y", Text: "x",
	}, date)
	if err == nil {
		t.Fatal("expected error for CRLF in subject")
	}
}

func TestSendUsesAuthOnlyWithCredentials(t *testing.T) {
	m, err := New(Config{Addr: "127.0.0.1:1025", From: "gw@internal.net"})
	if err != nil {
		t.Fatal(err)
	}
	var gotAuth smtp.Auth
	var gotTo []string
	m.send = func(_ string, a smtp.Auth, _ string, to []string, _ []byte) error {
		gotAuth, gotTo = a, to
		return nil
	}
	if err := m.SendPlain("duty-engineer@internal.net", "s", "b"); err != nil {
		t.Fatal(err)
	}
	if gotAuth != nil || len(gotTo) != 1 {
		t.Errorf("auth=%v to=%v", gotAuth, gotTo)
	}

	m.cfg.Username, m.cfg.Password = "user", "pass"
	_ = m.SendPlain("duty-engineer@internal.net", "s", "b")
	if gotAuth == nil {
		t.Error("expected PlainAuth when credentials set")
	}
}
