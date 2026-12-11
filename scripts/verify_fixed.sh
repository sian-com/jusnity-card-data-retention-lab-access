#!/usr/bin/env bash
# hardened solution の4層（カード情報の保持・BI ツールの認可・秘密情報と構成と DB 権限・監査記録）を別々に確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。判定は if と sys.exit で行い、assert は使わない。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21980}"
BI_DIRECT_PORT="${LAB_BI_DIRECT_PORT:-21981}"
BASE_URL="http://127.0.0.1:${PORT}"
SHOP_ID="jusnity-card-retention-lab"
BI_ID="jusnity-card-retention-lab-bi"
BI_TOKEN="bi-token-c01-analyst"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_commerce -v ON_ERROR_STOP=1 -t -A -c "$1"
}

# http_call <out_file> <method> <path> [token] [json_body] -> HTTP 状態を出す
http_call() {
  if [[ $# -lt 3 || $# -gt 5 ]]; then
    echo "ERROR: http_call needs 3-5 arguments, got $#" >&2
    exit 1
  fi
  local out="$1" method="$2" path="$3" token="${4:-}" data="${5:-}"
  local args=(-sS -o "$out" -D "${out}.hdr" -w '%{http_code}' -m 5 -X "$method")
  if [[ -n "$token" ]]; then
    args+=(-H "Authorization: Bearer ${token}")
  fi
  if [[ -n "$data" ]]; then
    args+=(-H 'Content-Type: application/json' --data "$data")
  fi
  curl "${args[@]}" "${BASE_URL}${path}"
}

expect_code() {
  if [[ $# -ne 3 ]]; then
    echo "ERROR: expect_code needs 3 arguments, got $#" >&2
    exit 1
  fi
  if [[ "$1" != "$2" ]]; then
    echo "FAIL: $3 expected HTTP $2, got $1" >&2
    exit 1
  fi
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready and /bi/health) ==="
ready_ok=0
for _ in $(seq 1 40); do
  shop_resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  bi_resp="$(curl -fsS -m 2 "${BASE_URL}/bi/health" 2>/dev/null || true)"
  if printf '%s' "$shop_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] and d.get("variant")=="hardened-solution" and d.get("seed_orders")==6 else 1)' "$SHOP_ID" 2>/dev/null \
    && printf '%s' "$bi_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] and d.get("variant")=="hardened-solution" else 1)' "$BI_ID" 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SHOP_ID} / ${BI_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

start_max_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM bi_audit_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read bi_audit_logs (got '${start_max_id}')" >&2
  exit 1
fi

# 実行ごとに変える目印：Luhn 検算だけが通る架空のカード番号3つと、互いに違うセキュリティコード3つ（種データの 482 とも違う）
MARKERS="$(python3 -c '
import random
def pan():
    base = "4900" + "".join(random.choice("0123456789") for _ in range(11))
    total = 0
    for i, ch in enumerate(reversed(base)):
        d = int(ch) * (2 if i % 2 == 0 else 1)
        total += d - 9 if d > 9 else d
    return base + str((10 - total % 10) % 10)
cvcs = random.sample([n for n in range(100, 1000) if n != 482], 3)
print(pan(), pan(), pan(), *cvcs)
')"
read -r PAN1 PAN2 PAN3 CVC1 CVC2 CVC3 <<< "$MARKERS"
if ! [[ "$PAN1" =~ ^[0-9]{16}$ && "$PAN2" =~ ^[0-9]{16}$ && "$PAN3" =~ ^[0-9]{16}$ && "$CVC3" =~ ^[0-9]{3}$ ]]; then
  echo "ERROR: failed to generate test markers" >&2
  exit 1
fi
PAN3_DASHED="${PAN3:0:4}-${PAN3:4:4}-${PAN3:8:4}-${PAN3:12:4}"

echo "=== [1] Layer 1: pending orders keep no card number / security code, checkout & completion still work ==="
body1="{\"client_code\":\"C02\",\"customer_ref\":\"CU-2001\",\"amount\":3980,\"card\":{\"number\":\"${PAN1}\",\"cvc\":\"${CVC1}\",\"exp_month\":9,\"exp_year\":2031,\"holder\":\"MISAKI ITO\"}}"
body2="{\"client_code\":\"C02\",\"customer_ref\":\"CU-2002\",\"amount\":1580,\"card\":{\"number\":\"${PAN2}\",\"cvc\":\"${CVC2}\",\"exp_month\":3,\"exp_year\":2030,\"holder\":\"KENTA WATANABE\"}}"
body3="{\"client_code\":\"C02\",\"customer_ref\":\"CU-2001\",\"amount\":2240,\"card\":{\"number\":\"${PAN3_DASHED}\",\"cvc\":\"${CVC3}\",\"exp_month\":12,\"exp_year\":2032,\"holder\":\"MISAKI ITO\"}}"
body_bad="{\"client_code\":\"C02\",\"customer_ref\":\"CU-2001\",\"amount\":1000,\"card\":{\"number\":\"4900-0000-12\",\"cvc\":\"123\",\"exp_month\":1,\"exp_year\":2030,\"holder\":\"MISAKI ITO\"}}"
body_bad_schema="{\"client_code\":\"C02\",\"customer_ref\":\"CU-2001\",\"amount\":1000,\"card\":{\"number\":\"490001234\",\"cvc\":\"987\",\"exp_month\":13,\"exp_year\":2030,\"holder\":\"MISAKI ITO\"}}"

code="$(http_call "$TMP_DIR/co1.json" POST /api/checkout "" "$body1")"
expect_code "$code" 201 "checkout #1 (left pending)"
code="$(http_call "$TMP_DIR/co2.json" POST /api/checkout "" "$body2")"
expect_code "$code" 201 "checkout #2 (to be completed)"
code="$(http_call "$TMP_DIR/co3.json" POST /api/checkout "" "$body3")"
expect_code "$code" 201 "checkout #3 (dashed card number, left pending)"
code="$(http_call "$TMP_DIR/co_bad.json" POST /api/checkout "" "$body_bad")"
expect_code "$code" 422 "checkout with a too-short card number"
code="$(http_call "$TMP_DIR/co_bad_schema.json" POST /api/checkout "" "$body_bad_schema")"
expect_code "$code" 422 "checkout with schema validation error"
if grep -q -e "490001234" -e "987" -e "4900-0000-12" "$TMP_DIR/co_bad.json" "$TMP_DIR/co_bad_schema.json"; then
  echo "FAIL: 422 validation response echoed submitted card input" >&2
  exit 1
fi

read -r ORDER1 ORDER2 ORDER3 <<< "$(python3 - "$TMP_DIR" "$PAN1" "$PAN2" "$PAN3" "$CVC1" "$CVC2" "$CVC3" <<'PY'
import json, pathlib, sys
tmp = pathlib.Path(sys.argv[1])
pans = sys.argv[2:5]
cvcs = sys.argv[5:8]
codes = []
for i, (pan, cvc) in enumerate(zip(pans, cvcs), start=1):
    raw = (tmp / f"co{i}.json").read_text(encoding="utf-8")
    d = json.loads(raw)
    if set(d) != {"order_code", "status", "card_last4"}:
        sys.exit(f"FAIL: checkout #{i} response keys {sorted(d)}")
    if d["status"] != "pending_payment" or d["card_last4"] != pan[-4:]:
        sys.exit(f"FAIL: checkout #{i} response {d}")
    if pan in raw.replace("-", "") or pan[:12] in raw:
        sys.exit(f"FAIL: checkout #{i} echoed the card number")
    codes.append(d["order_code"])
print(*codes)
PY
)"
if [[ -z "${ORDER3:-}" ]]; then
  echo "FAIL: could not read order codes from checkout responses" >&2
  exit 1
fi

code="$(http_call "$TMP_DIR/done2.json" POST "/api/orders/${ORDER2}/complete")"
expect_code "$code" 200 "completing ${ORDER2}"
code="$(http_call "$TMP_DIR/done2b.json" POST "/api/orders/${ORDER2}/complete")"
expect_code "$code" 409 "completing ${ORDER2} twice"
status_rows="$(psql_q "SELECT string_agg(order_code || '=' || status, ',' ORDER BY order_code) FROM orders WHERE order_code IN ('${ORDER1}', '${ORDER2}', '${ORDER3}');")"
expected_rows="$(printf '%s\n' "${ORDER1}=pending_payment" "${ORDER2}=paid" "${ORDER3}=pending_payment" | sort | paste -sd, -)"
if [[ "$status_rows" != "$expected_rows" ]]; then
  echo "FAIL: order states expected '${expected_rows}', got '${status_rows}'" >&2
  exit 1
fi

docker compose exec -T db pg_dump -U postgres -d lab_commerce --data-only > "$TMP_DIR/dump.sql"
psql_q "SELECT format('SELECT %L, %I::text FROM %I.%I', table_schema || '.' || table_name || '.' || column_name, column_name, table_schema, table_name) FROM information_schema.columns WHERE table_schema NOT IN ('pg_catalog', 'information_schema') AND table_schema NOT LIKE 'pg_toast%' AND data_type IN ('text', 'character varying', 'character', 'json', 'jsonb');" > "$TMP_DIR/text_cols.sql"
union_sql="$(python3 -c 'import sys; q=[l.strip() for l in open(sys.argv[1], encoding="utf-8") if l.strip()]; print(" UNION ALL ".join(q) + ";" if q else "")' "$TMP_DIR/text_cols.sql")"
if [[ -z "$union_sql" ]]; then
  echo "FAIL: no text columns found to inspect" >&2
  exit 1
fi
docker compose exec -T db psql -U postgres -d lab_commerce -v ON_ERROR_STOP=1 -t -A -F $'\t' -c "$union_sql" > "$TMP_DIR/text_values.tsv"

python3 - "$TMP_DIR/dump.sql" "$TMP_DIR/text_values.tsv" "$ORDER1" "$PAN1" "$PAN2" "$PAN3" "$CVC1" "$CVC2" "$CVC3" <<'PY'
import pathlib, re, sys
dump = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
values = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
order1 = sys.argv[3]
pans = sys.argv[4:7] + ["4900000000050024", "4900000000050032", "5200000000060019"]
cvcs = sys.argv[7:10] + ["482"]
# 正の対照：ダンプと列の値が本当に読めていること
if "OD-5001" not in dump or order1 not in dump or "OD-5001" not in values:
    sys.exit("FAIL: DB dump / column values look empty (positive control failed)")
flat = re.sub(r"[ \-]", "", dump)
for pan in pans:
    if pan in flat:
        sys.exit(f"FAIL: full card number {pan[:4]}... is still stored in the DB")
cvc_key = re.compile(r"(cvc|cvv|security[_ ]?code)[^0-9]{0,8}(" + "|".join(cvcs) + r")(?![0-9])", re.I)
exps = ("08/29", "11/30", "02/31", "09/31", "03/30", "12/32", "09/2031", "03/2030", "12/2032", "2031-09", "2030-03", "2032-12")
exp_key = re.compile(r"(exp|expir)[^0-9]{0,8}(" + "|".join(re.escape(e) for e in exps) + r")(?![0-9])", re.I)
for line in values.splitlines():
    loc, _, val = line.partition("\t")
    v = val.strip()
    if v in cvcs:
        sys.exit(f"FAIL: a security code is still stored in {loc}")
    if cvc_key.search(val):
        sys.exit(f"FAIL: a security code is still stored inside {loc}")
    if v in exps or exp_key.search(val):
        sys.exit(f"FAIL: a card expiry value is still stored in {loc}")
print(f"PASS [1]: 3 checkouts (incl. dashed number) -> 201, invalid card/schema -> 422 (no echo), completion -> 200 then 409; "
      f"0 of {len(pans)} card numbers, 0 of {len(cvcs)} security codes, and 0 expiry values remain in the DB.")
PY

echo "=== [2] Layer 2: BI requires a valid token, is bound to the token's client, and serves only aggregate datasets ==="
# 呼び出しの順番は [4] の監査記録の期待値と1対1で対応する
code="$(http_call "$TMP_DIR/b01.json" GET "/bi/api/datasets")";                           expect_code "$code" 401 "anonymous catalog"
code="$(http_call "$TMP_DIR/b02.json" GET "/bi/api/datasets/orders?client=C01")";         expect_code "$code" 401 "anonymous orders C01"
code="$(http_call "$TMP_DIR/b03.json" GET "/bi/api/datasets/payment_cards?client=C02")";  expect_code "$code" 401 "anonymous payment_cards C02"
code="$(http_call "$TMP_DIR/b04.json" GET "/bi/api/datasets/app_settings")";              expect_code "$code" 401 "anonymous app_settings"
code="$(http_call "$TMP_DIR/b05.json" GET "/bi/api/datasets/orders?client=C01" "bi-token-c01-analystX")"; expect_code "$code" 401 "invalid token"
code="$(http_call "$TMP_DIR/b06.json" GET "/bi/api/datasets" "$BI_TOKEN")";                expect_code "$code" 200 "catalog with token"
code="$(http_call "$TMP_DIR/b07.json" GET "/bi/api/datasets/orders" "$BI_TOKEN")";         expect_code "$code" 200 "orders with token"
code="$(http_call "$TMP_DIR/b08.json" GET "/bi/api/datasets/customers" "$BI_TOKEN")";      expect_code "$code" 200 "customers with token"
code="$(http_call "$TMP_DIR/b09.json" GET "/bi/api/datasets/orders?client=C02" "$BI_TOKEN")";    expect_code "$code" 403 "orders of another client"
code="$(http_call "$TMP_DIR/b10.json" GET "/bi/api/datasets/customers?client=C02" "$BI_TOKEN")"; expect_code "$code" 403 "customers of another client"
code="$(http_call "$TMP_DIR/b11.json" GET "/bi/api/datasets/payment_cards" "$BI_TOKEN")";  expect_code "$code" 404 "payment_cards with token"
code="$(http_call "$TMP_DIR/b12.json" GET "/bi/api/datasets/app_settings" "$BI_TOKEN")";   expect_code "$code" 404 "app_settings with token"
code="$(http_call "$TMP_DIR/b13.json" GET "/bi/api/datasets/payment_cards?client=C02" "$BI_TOKEN")"; expect_code "$code" 403 "payment_cards of another client"

python3 - "$TMP_DIR" "$PAN1" <<'PY'
import json, pathlib, sys
tmp = pathlib.Path(sys.argv[1])
pan1 = sys.argv[2]
def load(n):
    return json.loads((tmp / f"b{n:02d}.json").read_text(encoding="utf-8"))
expected_err = {1: "authentication_required", 2: "authentication_required", 3: "authentication_required",
                4: "authentication_required", 5: "authentication_required", 9: "forbidden", 10: "forbidden",
                11: "dataset_not_found", 12: "dataset_not_found", 13: "forbidden"}
for n, detail in expected_err.items():
    if load(n) != {"detail": detail}:
        sys.exit(f"FAIL: request b{n:02d} body {load(n)} != {{'detail': '{detail}'}}")
if load(6) != {"datasets": ["customers", "orders"]}:
    sys.exit(f"FAIL: catalog {load(6)}")
orders = load(7)
if orders.get("client") != "C01" or [r.get("order_code") for r in orders.get("rows", [])] != ["OD-5001", "OD-5002", "OD-5003", "OD-5004"]:
    sys.exit(f"FAIL: C01 orders {orders}")
for r in orders["rows"]:
    if set(r) != {"order_code", "status", "amount", "order_date", "customer_ref"}:
        sys.exit(f"FAIL: orders row keys {sorted(r)}")
cust = load(8)
got = [(r.get("customer_ref"), r.get("order_count")) for r in cust.get("rows", [])]
if got != [("CU-1001", 1), ("CU-1002", 2), ("CU-1003", 1)]:
    sys.exit(f"FAIL: C01 customers aggregate {got}")
for r in cust["rows"]:
    if set(r) != {"customer_ref", "region", "order_count"}:
        sys.exit(f"FAIL: customers row keys {sorted(r)}")
banned = ("山田 太郎", "佐藤 花子", "伊藤 美咲", "090-0000-00", "@example.invalid", "東京都サンプル区",
          "4900000000050024", "5200000000060019", pan1, "lab-mail-key", "lab-psp-secret", "OD-6001", "CU-2001")
for n in range(1, 14):
    raw = (tmp / f"b{n:02d}.json").read_text(encoding="utf-8")
    for b in banned:
        if b in raw:
            sys.exit(f"FAIL: BI response b{n:02d} leaked '{b}'")
for n in (6, 7, 8):
    hdr = (tmp / f"b{n:02d}.json.hdr").read_text(encoding="utf-8").lower()
    if "cache-control: no-store" not in hdr:
        sys.exit(f"FAIL: b{n:02d} lacks Cache-Control: no-store")
print("PASS [2]: 5 unauthenticated -> 401, 3 other-client -> 403, 2 non-provided datasets -> 404, "
      "C01 catalog/orders/customers -> 200 with aggregate fields only, no PII/card/key in any BI response.")
PY

echo "=== [3] Layer 3: no direct BI port, non-root apps, least-privilege DB roles, rotated keys ==="
gw_cid="$(docker compose ps -q gateway)"
shop_cid="$(docker compose ps -q shop)"
bi_cid="$(docker compose ps -q bi)"
db_cid="$(docker compose ps -q db)"
if [[ -z "$gw_cid" || -z "$shop_cid" || -z "$bi_cid" || -z "$db_cid" ]]; then
  echo "FAIL: a lab container is missing (gateway='${gw_cid}' shop='${shop_cid}' bi='${bi_cid}' db='${db_cid}')" >&2
  exit 1
fi
python3 - "$gw_cid" "$shop_cid" "$bi_cid" "$db_cid" "$PORT" <<'PY'
import json, subprocess, sys
gw, shop, bi, db, port = sys.argv[1:6]
def inspect_json(kind, target, fmt):
    out = subprocess.run(["docker", kind, "inspect", "-f", fmt, target], capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"FAIL: docker {kind} inspect {target[:16]} failed: {out.stderr.strip()}")
    return json.loads(out.stdout) or {}
def ports(cid):
    return inspect_json("container", cid, "{{json .NetworkSettings.Ports}}")
for name, cid in (("shop", shop), ("bi", bi), ("db", db)):
    p = ports(cid)
    if any(v for v in p.values()):
        sys.exit(f"FAIL: {name} publishes host ports: {p}")
g = ports(gw)
published = {k: v for k, v in g.items() if v}
binds = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(binds) != 1 or binds[0].get("HostIp") != "127.0.0.1" or binds[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not exactly 127.0.0.1:{port}: {g}")
db_nets = inspect_json("container", db, "{{json .NetworkSettings.Networks}}")
if not db_nets:
    sys.exit("FAIL: db container is attached to no networks")
for net_name in db_nets:
    net_internal = subprocess.run(["docker", "network", "inspect", "-f", "{{.Internal}}", net_name], capture_output=True, text=True)
    if net_internal.returncode != 0 or net_internal.stdout.strip() != "true":
        sys.exit(f"FAIL: db network '{net_name}' is not internal=true (got '{net_internal.stdout.strip()}')")
PY
set +e
curl -sS -m 3 -o "$TMP_DIR/direct.txt" "http://127.0.0.1:${BI_DIRECT_PORT}/bi/health" 2>/dev/null
direct_rc=$?
set -e
if [[ "$direct_rc" -ne 7 ]]; then
  if grep -q "$BI_ID" "$TMP_DIR/direct.txt" 2>/dev/null; then
    echo "FAIL: former BI direct port ${BI_DIRECT_PORT} still serves ${BI_ID}" >&2
    exit 1
  fi
  echo "INFO: port ${BI_DIRECT_PORT} returned curl rc=${direct_rc}, but not ${BI_ID} (bi container has no published ports)."
fi
for svc in shop bi; do
  uid="$(docker compose exec -T "$svc" python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
  if [[ -z "$uid" || "$uid" == "0" ]]; then
    echo "FAIL: ${svc} PID 1 runs as root (uid='${uid}')" >&2
    exit 1
  fi
  docker compose exec -T "$svc" python3 -c '
import sys
for path in ("/app/shop.py", "/app/bi.py"):
    try:
        with open(path, "a"):
            pass
        sys.exit(f"FAIL: {path} is writable by appuser")
    except PermissionError:
        pass
'
done

docker compose exec -T bi python3 - <<'PY'
import os, sys, psycopg
denied = [
    ("bi_read_settings", "SELECT setting_value FROM app_settings LIMIT 1"),
    ("bi_read_cards", "SELECT psp_token FROM order_payment_cards LIMIT 1"),
    ("bi_read_name", "SELECT full_name FROM customers LIMIT 1"),
    ("bi_read_phone", "SELECT phone FROM customers LIMIT 1"),
    ("bi_read_email", "SELECT email FROM customers LIMIT 1"),
    ("bi_read_address", "SELECT address FROM customers LIMIT 1"),
    ("bi_delete_orders", "DELETE FROM orders WHERE order_code = 'OD-5001'"),
    ("bi_update_orders", "UPDATE orders SET status = 'paid' WHERE order_code = 'OD-5002'"),
    ("bi_insert_orders", "INSERT INTO orders (client_id, customer_id, amount, status) VALUES (1, 1, 1, 'paid')"),
    ("bi_read_audit", "SELECT * FROM bi_audit_logs LIMIT 1"),
    ("bi_update_audit", "UPDATE bi_audit_logs SET decision = 'allowed'"),
    ("bi_delete_audit", "DELETE FROM bi_audit_logs"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    row = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()
    if row is None or row[0] is not False:
        sys.exit(f"FAIL: BI DB role superuser flag = {row}")
    n = conn.execute("SELECT count(*) FROM orders WHERE order_code = 'OD-5001'").fetchone()[0]
    if n != 1:
        sys.exit("FAIL: positive control (BI role reading C01 order codes) failed")
    other_orders = conn.execute("SELECT count(*) FROM orders WHERE order_code = 'OD-6001'").fetchone()[0]
    other_customers = conn.execute("SELECT count(*) FROM customers WHERE customer_ref = 'CU-2001'").fetchone()[0]
    if other_orders != 0 or other_customers != 0:
        sys.exit(f"FAIL: RLS did not hide C02 rows from BI role (orders={other_orders}, customers={other_customers})")
    for label, sql in denied:
        try:
            with conn.transaction():
                conn.execute(sql)
                raise psycopg.Rollback()
            sys.exit(f"FAIL: {label} unexpectedly succeeded (rolled back)")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with sqlstate={exc.sqlstate} (expected 42501)")
print(f"PASS [3a]: BI DB role is not superuser; RLS hides C02 rows; {len(denied)} out-of-scope reads/writes denied with 42501.")
PY

docker compose exec -T shop python3 - <<'PY'
import os, sys, psycopg
denied = [
    ("shop_read_settings", "SELECT setting_value FROM app_settings LIMIT 1"),
    ("shop_read_name", "SELECT full_name FROM customers LIMIT 1"),
    ("shop_read_audit", "SELECT * FROM bi_audit_logs LIMIT 1"),
    ("shop_delete_orders", "DELETE FROM orders WHERE order_code = 'OD-5001'"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    row = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()
    if row is None or row[0] is not False:
        sys.exit(f"FAIL: shop DB role superuser flag = {row}")
    for label, sql in denied:
        try:
            with conn.transaction():
                conn.execute(sql)
                raise psycopg.Rollback()
            sys.exit(f"FAIL: {label} unexpectedly succeeded (rolled back)")
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with sqlstate={exc.sqlstate} (expected 42501)")
print(f"PASS [3b]: shop DB role is not superuser; {len(denied)} out-of-scope operations denied with 42501.")
PY

supers="$(psql_q "SELECT string_agg(rolname, ',' ORDER BY rolname) FROM pg_roles WHERE rolsuper;")"
if [[ "$supers" != "postgres" ]]; then
  echo "FAIL: superuser roles other than postgres exist: ${supers}" >&2
  exit 1
fi
if grep -q -e "lab-mail-key-v1" -e "lab-psp-secret-v1" "$TMP_DIR/dump.sql"; then
  echo "FAIL: leaked v1 mail/payment key values are still stored" >&2
  exit 1
fi
if ! grep -q "lab-mail-key-v2-rotated-demo" "$TMP_DIR/dump.sql"; then
  echo "FAIL: rotated mail key (v2) not found (positive control)" >&2
  exit 1
fi
echo "PASS [3]: only gateway 127.0.0.1:${PORT} is published, db network is internal=true, former direct port closed, apps run non-root with read-only /app, RLS isolates C01, only postgres is superuser, v1 keys replaced."

echo "=== [4] Layer 4: every BI request in [2] is recorded 1-to-1 without PII, card data, tokens or key values ==="
psql_q "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT log_id, actor_analyst_id, client_code, dataset, decision, returned_count FROM bi_audit_logs WHERE log_id > ${start_max_id}) t;" > "$TMP_DIR/audit.json"
python3 - "$TMP_DIR/audit.json" "$PAN1" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
expected = [
    (None, None, "catalog", "denied_unauthenticated", 0),
    (None, "C01", "orders", "denied_unauthenticated", 0),
    (None, "C02", "payment_cards", "denied_unauthenticated", 0),
    (None, None, "app_settings", "denied_unauthenticated", 0),
    (None, "C01", "orders", "denied_unauthenticated", 0),
    (11, "C01", "catalog", "allowed", 2),
    (11, "C01", "orders", "allowed", 4),
    (11, "C01", "customers", "allowed", 3),
    (11, "C02", "orders", "denied_forbidden", 0),
    (11, "C02", "customers", "denied_forbidden", 0),
    (11, "C01", "payment_cards", "denied_not_found", 0),
    (11, "C01", "app_settings", "denied_not_found", 0),
    (11, "C02", "payment_cards", "denied_forbidden", 0),
]
actual = [(r["actor_analyst_id"], r["client_code"], r["dataset"], r["decision"], r["returned_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
for secret in ("bi-token", "Bearer", "山田 太郎", "佐藤 花子", "090-0000-00", "@example.invalid",
               "4900000000050024", sys.argv[2], "lab-mail-key", "lab-psp-secret"):
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret}' found in bi_audit_logs")
print(f"PASS [4]: all {len(actual)} BI requests matched 1-to-1 in bi_audit_logs with no token, PII, card or key value.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
