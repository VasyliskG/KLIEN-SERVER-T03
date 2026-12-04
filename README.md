# KLIEN-SERVER-T03 — Secure Alert Gateway (mTLS + SMTP)

Практична робота № 3. **Налаштування захищеного каналу mTLS та протокол SMTP.**

Консольний шлюз критичних сповіщень: mTLS TCP-сервер приймає алерти **лише** від клієнтів із сертифікатом
спільного Root CA, витягує з сертифіката особу клієнта (Zero Trust аудит) і надсилає черговому інженеру
MIME-лист (HTML + вкладення `incident_report.log` у Base64) через `net/smtp`.

```
 ┌──────────────┐   mTLS (TLS 1.3)    ┌───────────────────────┐   SMTP :1025   ┌──────────┐
 │ client       │ ──────────────────▶ │ server (:8443)        │ ─────────────▶ │ Mailpit  │
 │ CN=dispatcher│  client.crt ◀──▶    │ RequireAndVerify-     │  MIME:         │ :8025 UI │
 │   -agent-01  │  server.crt         │ ClientCert + аудит CN │  HTML + .log   └──────────┘
 └──────────────┘                     └───────────────────────┘
```

## Структура проєкту

| Шлях | Вміст |
|------|-------|
| `certs/generate_certs.sh` | генерація PKI через `openssl`: Root CA, `server` (SAN `localhost`, `127.0.0.1`, EKU `serverAuth`), `client` (`CN=dispatcher-agent-01`, EKU `clientAuth`), а також «чужий» `rogue-ca` / `rogue-client` для перевірки відмови |
| `internal/pki` | `LoadCAPool`, `LoadKeyPair`, `ServerConfig` (`RequireAndVerifyClientCert`, `ClientCAs`, TLS 1.3), `ClientConfig` (`Certificates`, `RootCAs`) |
| `internal/gateway` | mTLS-сервер: `tls.NewListener`, явний `HandshakeContext`, аудит `ConnectionState().PeerCertificates`, читання алерту (ліміт 4 KiB, дедлайни), інтерфейс `Notifier` |
| `internal/mailer` | SMTP-модуль на `net/smtp`: заголовки `From/To/Subject/Date/Message-ID`, plain-лист (рівень 2) і `multipart/mixed` → `multipart/alternative` (text + HTML) + Base64-вкладення по 76 символів (рівень 3), `PlainAuth` за наявності логіна |
| `internal/notify` | перетворення інциденту на лист: HTML-шаблон (`html/template`, екранування), текстова версія, звіт `incident_report.log` |
| `server/main.go` | точка входу шлюзу (прапорці, graceful shutdown по Ctrl+C) |
| `client/main.go` | агент диспетчеризації: `tls.Dialer`, відправка алерту, читання відповіді |
| `*_test.go` | тести з PKI, згенерованою в пам'яті: авторизований клієнт, клієнт без сертифіката, сертифікат чужого CA, сертифікат без `clientAuth`; розбір MIME-листа; захист від header injection та XSS у HTML |

## Реалізація рівнів

### Рівень 1 — PKI та mTLS-шлюз
- `certs/generate_certs.sh` створює ланцюжок довіри й перевіряє його `openssl verify`.
- Сервер: `tls.Config{Certificates, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs, MinVersion: TLS13}`, порт `:8443`.
  `gateway.Server.Serve` відмовляється стартувати, якщо `ClientAuth` інший — неможливо випадково запустити шлюз без mTLS.
- Кожне з'єднання обробляється в окремій горутині; рукостискання викликається явно (`HandshakeContext`), тому відмова
  логується одразу: `tls: client didn't provide a certificate` / `x509: certificate signed by unknown authority`.
- Клієнт (`tls.Dialer`) пред'являє `client.crt` і перевіряє сервер за `ca.crt` + SAN.
- Без прапорця `-no-mail` сервер відповідає `ALERT PROCESSED AND DISPATCHED`; з `-no-mail` (чистий рівень 1) —
  `[SERVER]: ALERT RECEIVED AND VERIFIED`.

### Рівень 2 — email через SMTP
- `mailer.New(Config{Addr, From, Username, Password})`, `SendPlain(to, subject, body)` / `Send(Message)`.
- Тема кодується `mime.QEncoding` (кирилиця), тіло — quoted-printable; CR/LF у заголовках відхиляються (захист від SMTP header injection).
- `smtp.SendMail` сам виконує `STARTTLS`, якщо сервер оголошує його в `EHLO`; `PlainAuth` вмикається лише коли задано `SMTP_USER`.
- Після прийому алерту сервер викликає `Notifier` → лист на `duty-engineer@internal.net` з текстом інциденту та часом реєстрації.
  Якщо SMTP недоступний, клієнт отримує `ALERT RECEIVED AND VERIFIED, NOTIFICATION FAILED`.

### Рівень 3 — Zero Trust аудит, MIME HTML + вкладення
- З `conn.ConnectionState().PeerCertificates[0]` береться `Subject.CommonName`, `SerialNumber`, `Issuer`, `NotBefore/NotAfter` —
  вони йдуть у лог, у лист («Запит надійшов від верифікованого пристрою [CN=dispatcher-agent-01]») та у звіт.
- Лист: `multipart/mixed; boundary=…` → `multipart/alternative` (text/plain + text/html з червоним індикатором тривоги і таблицею)
  + `incident_report.log` (`Content-Disposition: attachment`, `Content-Transfer-Encoding: base64`).
- Текст алерту приходить від мережі, тому HTML будується через `html/template` (автоекранування), а керівні символи в алерті відхиляються.

## Запуск

Потрібні Go 1.22+, `openssl`, Docker (для Mailpit).

```bash
git clone git@github.com:VasyliskG/KLIEN-SERVER-T03.git
cd KLIEN-SERVER-T03

./certs/generate_certs.sh                                          # 1. PKI (ключі не комітяться, див. .gitignore)
docker run -d --name mailpit -p 1025:1025 -p 8025:8025 axllent/mailpit   # 2. SMTP-емулятор, UI: http://localhost:8025

go run ./server                                                    # 3. термінал 1 — шлюз
go run ./client                                                    # 4. термінал 2 — авторизований клієнт

# 5. неавторизовані спроби
curl -k https://localhost:8443                                     # без сертифіката
openssl s_client -connect localhost:8443                           # без -cert
go run ./client -cert rogue-client -force-cert                     # сертифікат чужого CA

go vet ./... && go test -race -v ./...                             # тести
```

Прапорці сервера: `-addr :8443`, `-certs certs`, `-smtp 127.0.0.1:1025`, `-from`, `-to duty-engineer@internal.net`, `-no-mail`.
Зовнішній SMTP (варіант Б, напр. Gmail з паролем застосунку):

```bash
SMTP_USER=me@gmail.com SMTP_PASS='app-password' go run ./server -smtp smtp.gmail.com:587 -from me@gmail.com -to me@gmail.com
```

Прапорці клієнта: `-addr 127.0.0.1:8443`, `-cert client`, `-ca ca.crt`, `-msg "..."`, `-force-cert`.

> **Чому потрібен `-force-cert` для rogue-клієнта.** У `CertificateRequest` сервер передає список прийнятних CA.
> Go-клієнт за замовчуванням не надсилає сертифікат, виданий іншим CA, — і сервер бачить просто
> `client didn't provide a certificate`. Прапорець змушує надіслати чужий сертифікат, щоб продемонструвати
> саме відмову перевірки ланцюжка: `x509: certificate signed by unknown authority`.
>
> **TLS 1.3.** Клієнт вважає рукостискання завершеним раніше, ніж сервер перевірить його сертифікат,
> тому відмову клієнт бачить уже при читанні відповіді (`remote error: tls: certificate required` /
> `unknown certificate authority`), а не в `Dial`.

## Скриншоти

Вивід консолей — реальний вивід програм, захоплений під час прогону та відрендерений у PNG; Mailpit — знімок вебінтерфейсу.

**mTLS-сервер** (успішний алерт + три відхилені підключення):

![server](docs/screenshots/server.png)

**Авторизований клієнт:**

![client](docs/screenshots/client.png)

**Неавторизовані підключення** (чужий CA, `curl`, `openssl s_client` без сертифіката):

![reject](docs/screenshots/reject.png)

**Лист у Mailpit** (HTML-верстка + вкладення `incident_report.log`):

![mailpit](docs/screenshots/mailpit.png)

**Відсутність помилок** (`go vet` + `go test -race`):

![tests](docs/screenshots/tests.png)

## Відповіді на контрольні питання

1. **TLS vs mTLS.** У звичайному TLS лише сервер надсилає `Certificate` + `CertificateVerify`, клієнт перевіряє його за довіреними CA.
   У mTLS сервер додатково надсилає `CertificateRequest`, а клієнт відповідає своїм `Certificate` і `CertificateVerify`
   (підпис транскрипту закритим ключем) — сервер перевіряє ланцюжок клієнта за `ClientCAs`. Обидві сторони автентифіковані.
2. **`tls.RequireAndVerifyClientCert`** — сервер вимагає сертифікат клієнта і перевіряє його ланцюжок до `ClientCAs`,
   строк дії та EKU `clientAuth`. Без сертифіката або з недійсним рукостискання обривається alert-ом
   (`certificate required`, `bad certificate`, `unknown CA`). Інші режими: `NoClientCert`, `RequestClientCert`,
   `RequireAnyClientCert` (без перевірки), `VerifyClientCertIfGiven`.
3. **mTLS у Zero Trust.** Автентифікація відбувається до передачі будь-яких даних прикладного рівня; закритий ключ ніколи
   не передається мережею (на відміну від пароля/API-ключа в заголовку, який можна перехопити, залогувати чи повторити);
   особа прив'язана до криптографії і має строк дії; відкликання/ротація централізовані через CA; канал одночасно шифрований.
4. **SAN.** Subject Alternative Name — розширення X.509 зі списком DNS-імен/IP/URI, для яких дійсний сертифікат.
   CN — довільний текст без типізації (не відрізнити ім'я хоста від назви), тому RFC 2818/6125 і CA/B Forum закріпили SAN
   як єдине джерело; Chrome з 58, Go з 1.15 ігнорують CN. Тому серверний сертифікат містить `DNS:localhost,IP:127.0.0.1`.
5. **STARTTLS (587) vs SMTPS (465).** STARTTLS: з'єднання починається відкритим текстом, після `EHLO` клієнт надсилає
   `STARTTLS` і канал «підвищується» до TLS (ризик downgrade, якщо TLS не вимагається явно). Порт 465 (implicit TLS):
   TLS-рукостискання одразу після TCP, жоден байт не йде відкрито. `smtp.SendMail` робить STARTTLS автоматично;
   для 465 потрібен `tls.Dial` + `smtp.NewClient`.
6. **MIME multipart.** `Content-Type: multipart/mixed; boundary=XYZ` — тіло ділиться рядками `--XYZ`, закінчується `--XYZ--`.
   Кожна частина має власні заголовки (`Content-Type`, `Content-Transfer-Encoding`, `Content-Disposition`) і порожній рядок
   перед вмістом. `boundary` — унікальний рядок, якого гарантовано немає у вмісті; частини можна вкладати
   (`multipart/alternative` для text+HTML усередині `mixed`).
7. **Base64.** SMTP історично 7-бітний і рядково-орієнтований: довжина рядка ≤ 998 байт, `CRLF` і `.` на початку рядка мають
   службове значення, байти > 127 і `NUL` можуть бути зіпсовані. Base64 перетворює будь-які байти на 64 безпечні ASCII-символи
   (+33% обсягу), рядки по 76 символів (RFC 2045).
8. **Mailpit/MailHog.** Листи не йдуть реальним людям, не потрібні облікові записи/паролі, немає ризику потрапити в спам-ліст;
   вебінтерфейс показує HTML, сирий MIME, заголовки, вкладення; REST API дозволяє в автотестах перевіряти, що лист надійшов
   і має правильний вміст; запускається одним Docker-контейнером у CI.
