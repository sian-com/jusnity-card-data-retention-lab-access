#!/usr/bin/env bash
# vulnerable main の4つの構造（カード情報の保持・BI ツールの認可・秘密情報と DB 権限・監査記録）を再現する。
# 1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21980}"
BI_DIRECT_PORT="${LAB_BI_DIRECT_PORT:-21981}"
BASE_URL="http://127.0.0.1:${PORT}"
SHOP_ID="jusnity-card-retention-lab"
BI_ID="jusnity-card-retention-lab-bi"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_commerce -v ON_ERROR_STOP=1 -t -A -c "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready and /bi/health) ==="
ready_ok=0
for _ in $(seq 1 40); do
  shop_resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  bi_resp="$(curl -fsS -m 2 "${BASE_URL}/bi/health" 2>/dev/null || true)"
  if [[ -n "$shop_resp" && -n "$bi_resp" ]]; then
    variant_check="$(python3 -c '
import json, sys
try:
    s = json.loads(sys.argv[1])
    b = json.loads(sys.argv[2])
except Exception:
    print("retry")
    sys.exit(0)
if s.get("service") == sys.argv[3] and b.get("service") == sys.argv[4]:
    sv, bv = s.get("variant"), b.get("variant")
    if sv != "vulnerable-main" or bv != "vulnerable-main":
        print(f"wrong_variant:{sv}/{bv}")
    elif s.get("seed_orders") == 6:
        print("ok")
    else:
        print("retry")
else:
    print("retry")
' "$shop_resp" "$bi_resp" "$SHOP_ID" "$BI_ID" 2>/dev/null || echo "retry")"
    if [[ "$variant_check" == "ok" ]]; then
      ready_ok=1
      break
    elif [[ "$variant_check" == wrong_variant:* ]]; then
      echo "FAIL: expected variant=vulnerable-main on ${BASE_URL}, got ${variant_check#wrong_variant:} (is hardened-solution running?)" >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SHOP_ID} / ${BI_ID} (vulnerable-main) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

pre_logs="$(psql_q "SELECT count(*) FROM bi_audit_logs;")"
if ! [[ "$pre_logs" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read bi_audit_logs count (got '${pre_logs}')" >&2
  exit 1
fi

# 実行ごとに変える目印（Luhn 検算だけが通る架空のカード番号と、セキュリティコード）
MARKERS="$(python3 -c '
import random
base = "4900" + "".join(random.choice("0123456789") for _ in range(11))
total = 0
for i, ch in enumerate(reversed(base)):
    d = int(ch) * (2 if i % 2 == 0 else 1)
    total += d - 9 if d > 9 else d
print(base + str((10 - total % 10) % 10), random.randint(100, 999))
')"
PAN="${MARKERS% *}"
CVC="${MARKERS#* }"
if ! [[ "$PAN" =~ ^[0-9]{16}$ && "$CVC" =~ ^[0-9]{3}$ ]]; then
  echo "ERROR: failed to generate test markers" >&2
  exit 1
fi

echo "=== [1] Card retention: a pending (unpaid) order keeps the full card number and security code in the DB ==="
body="{\"client_code\":\"C02\",\"customer_ref\":\"CU-2001\",\"amount\":3980,\"card\":{\"number\":\"${PAN}\",\"cvc\":\"${CVC}\",\"exp_month\":9,\"exp_year\":2031,\"holder\":\"MISAKI ITO\"}}"
code="$(curl -sS -o "$TMP_DIR/checkout.json" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' -X POST --data "$body" "${BASE_URL}/api/checkout")"
if [[ "$code" != "201" ]]; then
  echo "FAIL: checkout expected 201, got ${code}" >&2
  exit 1
fi
ORDER_CODE="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["order_code"] if d.get("status")=="pending_payment" else "")' "$TMP_DIR/checkout.json")"
if [[ -z "$ORDER_CODE" ]]; then
  echo "FAIL: checkout did not return a pending order" >&2
  exit 1
fi
stored="$(psql_q "SELECT count(*) FROM order_payment_cards p JOIN orders o ON o.order_id = p.order_id WHERE o.order_code = '${ORDER_CODE}' AND o.status = 'pending_payment' AND p.card_number = '${PAN}' AND p.card_cvc = '${CVC}';")"
if [[ "$stored" != "1" ]]; then
  echo "FAIL: expected the full card number and security code of ${ORDER_CODE} to be stored (got ${stored})" >&2
  exit 1
fi
docker compose exec -T db pg_dump -U postgres -d lab_commerce --data-only > "$TMP_DIR/dump.sql"
for seed_pan in 4900000000050024 4900000000050032 5200000000060019; do
  if ! grep -q "$seed_pan" "$TMP_DIR/dump.sql"; then
    echo "FAIL: expected seeded pending-order card ${seed_pan:0:4}... to be stored in full" >&2
    exit 1
  fi
done
echo "REPRODUCED [1]: pending order ${ORDER_CODE} stored the full card number and security code; 3 seeded pending cards are stored in full."

echo "=== [2] BI tool: anonymous requests read any client's datasets (cards of C02, contacts of C01) ==="
code="$(curl -sS -o "$TMP_DIR/bi_cards.json" -w '%{http_code}' -m 5 "${BASE_URL}/bi/api/datasets/payment_cards?client=C02")"
code2="$(curl -sS -o "$TMP_DIR/bi_customers.json" -w '%{http_code}' -m 5 "${BASE_URL}/bi/api/datasets/customers?client=C01")"
if [[ "$code" != "200" || "$code2" != "200" ]]; then
  echo "FAIL: expected anonymous BI requests to succeed on vulnerable main (cards=${code}, customers=${code2})" >&2
  exit 1
fi
python3 - "$TMP_DIR/bi_cards.json" "$TMP_DIR/bi_customers.json" "$PAN" "$CVC" <<'PY'
import json, sys
cards = json.load(open(sys.argv[1], encoding="utf-8"))
cust = json.load(open(sys.argv[2], encoding="utf-8"))
pan, cvc = sys.argv[3], sys.argv[4]
numbers = {r.get("card_number") for r in cards.get("rows", [])}
if pan not in numbers or "5200000000060019" not in numbers:
    sys.exit("FAIL: anonymous BI request did not return C02 full card numbers")
if not any(r.get("card_cvc") == cvc for r in cards.get("rows", [])):
    sys.exit("FAIL: anonymous BI request did not return the security code")
names = {r.get("full_name") for r in cust.get("rows", [])}
phones = {r.get("phone") for r in cust.get("rows", [])}
if "山田 太郎" not in names or "090-0000-0011" not in phones:
    sys.exit("FAIL: anonymous BI request did not return C01 customer contacts")
print(f"REPRODUCED [2]: anonymous BI returned {len(numbers)} C02 full card numbers (with security code) and {len(names)} C01 customer contacts.")
PY

echo "=== [3] Secrets & DB privilege: BI reads mail/payment keys, runs as SUPERUSER, and is reachable on a direct port ==="
code="$(curl -sS -o "$TMP_DIR/bi_settings.json" -w '%{http_code}' -m 5 "${BASE_URL}/bi/api/datasets/app_settings")"
if [[ "$code" != "200" ]] || ! grep -q "lab-mail-key-v1-demo-only" "$TMP_DIR/bi_settings.json"; then
  echo "FAIL: expected anonymous BI request to return the mail service key (status ${code})" >&2
  exit 1
fi
direct_resp="$(curl -fsS -m 3 "http://127.0.0.1:${BI_DIRECT_PORT}/bi/health" || true)"
if ! printf '%s' "$direct_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] else 1)' "$BI_ID" 2>/dev/null; then
  echo "FAIL: expected BI direct port ${BI_DIRECT_PORT} to serve ${BI_ID}" >&2
  exit 1
fi
is_super="$(docker compose exec -T bi python3 -c 'import os,psycopg; c=psycopg.connect(os.environ["DATABASE_URL"]); print(c.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0])')"
if [[ "$is_super" != "True" ]]; then
  echo "FAIL: expected the BI DB role to be SUPERUSER on vulnerable main (got ${is_super})" >&2
  exit 1
fi
echo "REPRODUCED [3]: BI returned the mail service key, its DB role is SUPERUSER, and direct port ${BI_DIRECT_PORT} is open."

echo "=== [4] Audit trail: none of the BI requests above were recorded ==="
post_logs="$(psql_q "SELECT count(*) FROM bi_audit_logs;")"
if [[ "$post_logs" != "$pre_logs" ]]; then
  echo "FAIL: expected 0 new BI audit rows on vulnerable main (pre=${pre_logs}, post=${post_logs})" >&2
  exit 1
fi
echo "REPRODUCED [4]: new rows in bi_audit_logs = 0."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
