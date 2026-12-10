#!/usr/bin/env bash
# Живая проверка серверов VPN через API панели.
#
# Создаёт два временных сервера (WireGuard и AmneziaWG) на адресах
# TEST-NET и префиксом e2e-, проверяет клиентов, .conf, QR, NAT,
# доступ в LAN и тумблер клиента на работающем интерфейсе, затем
# удаляет всё. Очистка выполняется при любом исходе (trap).
#
# Не трогает серверы и интерфейсы, которые не начинаются с e2e-.
#
# Использование:
#   NETMGR_PASS='...' scripts/e2e-vpn.sh [https://127.0.0.1] [admin]

set -u
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH"

URL="${1:-https://127.0.0.1}"
USER_NAME="${2:-admin}"
PASS="${NETMGR_PASS:?задайте пароль панели в переменной NETMGR_PASS}"

WG_ID="e2e-wg"
AWG_ID="e2e-awg"
WG_PORT=51870
AWG_PORT=51871
ENDPOINT="vpn.e2e.example.com"

JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT
FAILED=0
PASSED=0
CSRF=""

# Очистка — только для серверов, которые создал сам скрипт.
cleanup() {
  for pair in "wireguard:$WG_ID" "awg:$AWG_ID"; do
    kind="${pair%%:*}"; id="${pair#*:}"
    api DELETE "/api/vpn/$kind/$id" >/dev/null 2>&1 || true
  done
  rm -f "$JAR"
}

ok()   { PASSED=$((PASSED + 1)); echo "  ✓ $*"; }
fail() { FAILED=$((FAILED + 1)); echo "  ✗ $*"; }
check() { # check "описание" команда...
  local desc="$1"; shift
  if "$@"; then ok "$desc"; else fail "$desc"; fi
}

# api МЕТОД ПУТЬ [JSON] — вывод ответа, код в переменной HTTP_CODE.
api() {
  local method="$1" path="$2" body="${3:-}"
  local args=(-sk -b "$JAR" -X "$method" -w '\n%{http_code}' "$URL$path")
  if [ -n "$CSRF" ] && [ "$method" != "GET" ]; then
    args+=(-H "X-CSRF-Token: $CSRF")
  fi
  if [ -n "$body" ]; then
    args+=(-H 'Content-Type: application/json' -d "$body")
  fi
  local out
  out="$(curl "${args[@]}")"
  HTTP_CODE="${out##*$'\n'}"
  printf '%s' "${out%$'\n'*}"
}

# nft_has ШАБЛОН / nft_lacks ШАБЛОН — проверки таблицы netmgr.
# Ошибка запуска nft — провал проверки, а не «правила нет».
nft_has()   { local out; out="$(nft list table inet netmgr 2>/dev/null)" || return 1; grep -q -- "$1" <<<"$out"; }
nft_lacks() { local out; out="$(nft list table inet netmgr 2>/dev/null)" || return 1; ! grep -q -- "$1" <<<"$out"; }

jq_py() { # jq_py ВЫРАЖЕНИЕ < json — выражение над переменной d
  python3 -c "import json,sys; d=json.load(sys.stdin); print($1)"
}

echo "Вход в панель $URL"
curl -sk -c "$JAR" -X POST "$URL/api/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$USER_NAME\",\"password\":\"$PASS\"}" -o /dev/null -w '%{http_code}' | grep -q 200 \
  || { echo "вход не выполнен"; exit 2; }
CSRF="$(api GET /api/session | jq_py "d['csrf_token']")"

# Не затираем чужие серверы с такими же именами.
for id in "$WG_ID" "$AWG_ID"; do
  if api GET /api/vpn-servers | python3 -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if any(s['id']=='$id' for s in d['servers']) else 1)"; then
    echo "сервер $id уже существует — отказ, чтобы не затереть чужой"; exit 2
  fi
done

trap cleanup EXIT

BEFORE_IFACES="$(sha256sum /etc/network/interfaces 2>/dev/null | cut -c1-16)"

echo "1. Серверы"
api POST /api/vpn-servers "{\"kind\":\"wireguard\",\"id\":\"$WG_ID\",\"name\":\"E2E WG\",\"address\":\"192.0.2.1/24\",\"listen_port\":$WG_PORT}" >/dev/null
check "создан WireGuard-сервер (код $HTTP_CODE)" [ "$HTTP_CODE" = 200 ]
api POST /api/vpn-servers "{\"kind\":\"awg\",\"id\":\"$AWG_ID\",\"name\":\"E2E AWG\",\"address\":\"198.51.100.1/24\",\"listen_port\":$AWG_PORT}" >/dev/null
check "создан AWG-сервер (код $HTTP_CODE)" [ "$HTTP_CODE" = 200 ]
api POST "/api/vpn/wireguard/$WG_ID/up" '{}' >/dev/null
check "WireGuard-сервер запущен" [ "$HTTP_CODE" = 200 ]
api POST "/api/vpn/awg/$AWG_ID/up" '{}' >/dev/null
check "AWG-сервер запущен" [ "$HTTP_CODE" = 200 ]

echo "2. Настройки доступа"
api PUT "/api/vpn-servers/wireguard/$WG_ID" "{\"name\":\"E2E WG\",\"address\":\"192.0.2.1/24\",\"listen_port\":$WG_PORT,\"mtu\":0,\"endpoint_host\":\"$ENDPOINT\",\"nat_mode\":\"full\",\"lan_access\":[\"203.0.113.0/24\"]}" >/dev/null
check "NAT «Полный» и доступ в LAN сохранены" [ "$HTTP_CODE" = 200 ]
check "правило NAT для подсети сервера в nftables" nft_has '192.0.2.0/24 masquerade'
check "правило доступа в LAN в nftables" nft_has "iifname \"$WG_ID\" ip daddr 203.0.113.0/24"
api PUT "/api/vpn-servers/wireguard/$WG_ID" "{\"name\":\"E2E WG\",\"address\":\"192.0.2.1/24\",\"listen_port\":$WG_PORT,\"mtu\":0,\"endpoint_host\":\"$ENDPOINT\",\"nat_mode\":\"none\",\"lan_access\":[]}" >/dev/null
check "очистка доступа в LAN (регрессия 1.0.36)" [ "$HTTP_CODE" = 200 ]
check "правило LAN убрано из nftables" nft_lacks "iifname \"$WG_ID\""

echo "3. Клиенты"
api POST "/api/vpn-servers/wireguard/$WG_ID/clients" '{"name":"phone"}' >/dev/null
check "клиент добавлен (код $HTTP_CODE)" [ "$HTTP_CODE" = 200 ]
SEG="$(api GET /api/vpn-servers | python3 -c "import json,sys; d=json.load(sys.stdin); print([c['seg'] for s in d['servers'] if s['id']=='$WG_ID' for c in s['clients']][0])")"
IP="$(api GET /api/vpn-servers | python3 -c "import json,sys; d=json.load(sys.stdin); print([c['ip'] for s in d['servers'] if s['id']=='$WG_ID' for c in s['clients']][0])")"
check "первый адрес клиента — 192.0.2.2 (получен $IP)" [ "$IP" = "192.0.2.2" ]

CONF="$(api GET "/api/vpn-servers/wireguard/$WG_ID/clients/$SEG/conf")"
check ".conf содержит Endpoint с портом" grep -q "Endpoint = $ENDPOINT:$WG_PORT" <<<"$CONF"
check ".conf содержит ключ клиента" grep -q "PrivateKey = " <<<"$CONF"
QR="$(api GET "/api/vpn-servers/wireguard/$WG_ID/clients/$SEG/qr")"
check "QR-код отдаётся как SVG" grep -q "<svg" <<<"$QR"

echo "4. Тумблер клиента на работающем интерфейсе"
peers() { wg show "$WG_ID" peers 2>/dev/null | wc -l; }
check "клиент есть в интерфейсе" [ "$(peers)" = 1 ]
api PUT "/api/vpn-servers/wireguard/$WG_ID/clients/$SEG" '{"name":"phone","ip":"","disabled":true}' >/dev/null
check "выключение убирает пира из интерфейса без перезапуска" [ "$(peers)" = 0 ]
api PUT "/api/vpn-servers/wireguard/$WG_ID/clients/$SEG" '{"name":"phone","ip":"","disabled":false}' >/dev/null
check "включение возвращает пира" [ "$(peers)" = 1 ]

echo "5. AWG: параметры обфускации"
api PUT "/api/vpn-servers/awg/$AWG_ID" "{\"name\":\"E2E AWG\",\"address\":\"198.51.100.1/24\",\"listen_port\":$AWG_PORT,\"mtu\":0,\"endpoint_host\":\"\",\"nat_mode\":\"none\",\"lan_access\":[],\"amnezia\":{\"jc\":5,\"jmin\":60,\"jmax\":90,\"s1\":1,\"s2\":2,\"h1\":11,\"h2\":22,\"h3\":33,\"h4\":44}}" >/dev/null
check "обфускация сохранена" grep -q "^Jc = 5" "/etc/amnezia/amneziawg/$AWG_ID.conf"

echo "6. Удаление"
api DELETE "/api/vpn-servers/wireguard/$WG_ID/clients/$SEG" >/dev/null
check "клиент удалён (код $HTTP_CODE)" [ "$HTTP_CODE" = 200 ]
api DELETE "/api/vpn/wireguard/$WG_ID" >/dev/null
api DELETE "/api/vpn/awg/$AWG_ID" >/dev/null
check "конфиги серверов удалены" sh -c "! test -e /etc/wireguard/$WG_ID.conf && ! test -e /etc/amnezia/amneziawg/$AWG_ID.conf"
check "интерфейсы удалены" sh -c "! ip link show $WG_ID >/dev/null 2>&1 && ! ip link show $AWG_ID >/dev/null 2>&1"
check "правила NAT серверов убраны из nftables" nft_lacks 'netmgr:nat-vpn"'

AFTER_IFACES="$(sha256sum /etc/network/interfaces 2>/dev/null | cut -c1-16)"
check "/etc/network/interfaces не изменён" [ "$BEFORE_IFACES" = "$AFTER_IFACES" ]

echo
echo "Итог: пройдено $PASSED, не пройдено $FAILED"
[ "$FAILED" -eq 0 ]
