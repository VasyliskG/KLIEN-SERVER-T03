#!/usr/bin/env bash
# Генерація локальної PKI для Secure Alert Gateway:
#   ca.crt / ca.key         — Root CA (центр довіри)
#   server.crt / server.key — сертифікат сервера (SAN: localhost, 127.0.0.1), підписаний Root CA
#   client.crt / client.key — сертифікат клієнта CN=dispatcher-agent-01, підписаний Root CA
#   rogue-*                 — «чужий» CA та клієнт, підписаний ним (для тесту відхилення)
set -euo pipefail

cd "$(dirname "$0")"
DAYS=365

echo "==> 1. Root CA"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days "$DAYS" \
  -keyout ca.key -out ca.crt -subj "/CN=MyRootCA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

echo "==> 2. Сертифікат сервера (SAN localhost/127.0.0.1)"
cat > server.cnf <<CNF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
CNF
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj "/CN=localhost"
openssl x509 -req -sha256 -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days "$DAYS" -extfile server.cnf

echo "==> 3. Сертифікат клієнта (CN=dispatcher-agent-01)"
cat > client.cnf <<CNF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
CNF
openssl req -newkey rsa:2048 -nodes -keyout client.key -out client.csr -subj "/CN=dispatcher-agent-01"
openssl x509 -req -sha256 -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out client.crt -days "$DAYS" -extfile client.cnf

echo "==> 4. Чужий CA та клієнт (для перевірки відхилення)"
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days "$DAYS" \
  -keyout rogue-ca.key -out rogue-ca.crt -subj "/CN=RogueCA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -newkey rsa:2048 -nodes -keyout rogue-client.key -out rogue-client.csr -subj "/CN=intruder-01"
openssl x509 -req -sha256 -in rogue-client.csr -CA rogue-ca.crt -CAkey rogue-ca.key -CAcreateserial \
  -out rogue-client.crt -days "$DAYS" -extfile client.cnf

rm -f ./*.csr ./*.srl ./*.cnf
chmod 600 ./*.key

echo "==> Перевірка ланцюжків довіри"
openssl verify -CAfile ca.crt server.crt client.crt
echo "Готово: $(pwd)"
