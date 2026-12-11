"""教材用の取引先向け BI ツール（hardened solution）。架空データだけを扱う。"""
import hmac
import os
import re

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-card-retention-lab-bi"
VARIANT = "hardened-solution"

app = FastAPI(title="Lab Client BI Tool (hardened solution)", docs_url=None, redoc_url=None, openapi_url=None)

# 取引先 C01 の分析担当者に発行したデモ用トークン（層2：毎回照合する）
BI_TOKENS = {
    "bi-token-c01-analyst": {"analyst_id": 11, "client_code": "C01"},
}

# 層2：集計に要るデータセットだけを提供する（カード表・設定表・顧客の連絡先は出さない）
DATASETS = {
    "orders": (
        "SELECT o.order_code, o.status, o.amount, o.created_at::date::text AS order_date, cu.customer_ref "
        "FROM orders o JOIN clients cl ON cl.client_id = o.client_id JOIN customers cu ON cu.customer_id = o.customer_id "
        "WHERE cl.client_code = %(client)s ORDER BY o.order_code"
    ),
    "customers": (
        "SELECT cu.customer_ref, cu.region, count(o.order_id)::int AS order_count "
        "FROM customers cu JOIN clients cl ON cl.client_id = cu.client_id "
        "LEFT JOIN orders o ON o.customer_id = cu.customer_id "
        "WHERE cl.client_code = %(client)s GROUP BY cu.customer_ref, cu.region ORDER BY cu.customer_ref"
    ),
}

CLIENT_RE = re.compile(r"^C\d{2}$")
DATASET_RE = re.compile(r"^[a-z_]{1,32}$")


def db() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def resolve_token(authorization: str | None) -> dict | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    presented = authorization[len("Bearer "):].strip()
    for token, info in BI_TOKENS.items():
        if hmac.compare_digest(presented.encode(), token.encode()):
            return info
    return None


def audit(actor: int | None, client_code: str | None, dataset: str, decision: str, returned: int) -> None:
    """層4：許可・拒否の両方を記録する。トークン・個人情報・カード情報・鍵の値は入れない。"""
    with db() as conn:
        conn.execute(
            "INSERT INTO bi_audit_logs (actor_analyst_id, client_code, dataset, decision, returned_count) "
            "VALUES (%s, %s, %s, %s, %s)",
            (actor, client_code, dataset, decision, returned),
        )


def safe_client(value: str | None) -> str | None:
    if value is None:
        return None
    return value if CLIENT_RE.fullmatch(value) else "invalid"


def safe_dataset(value: str) -> str:
    return value if DATASET_RE.fullmatch(value) else "invalid"


def reply(status: int, body: dict) -> JSONResponse:
    return JSONResponse(status_code=status, content=body, headers={"Cache-Control": "no-store"})


@app.get("/bi/health")
def health():
    return {"service": SERVICE_ID, "variant": VARIANT}


@app.get("/bi/api/datasets")
def list_datasets(authorization: str | None = Header(default=None)):
    who = resolve_token(authorization)
    if who is None:
        audit(None, None, "catalog", "denied_unauthenticated", 0)
        return reply(401, {"detail": "authentication_required"})
    audit(who["analyst_id"], who["client_code"], "catalog", "allowed", len(DATASETS))
    return reply(200, {"datasets": sorted(DATASETS)})


@app.get("/bi/api/datasets/{name}")
def get_dataset(name: str, request: Request, authorization: str | None = Header(default=None)):
    requested = request.query_params.get("client")
    ds = safe_dataset(name)
    who = resolve_token(authorization)
    if who is None:
        audit(None, safe_client(requested), ds, "denied_unauthenticated", 0)
        return reply(401, {"detail": "authentication_required"})
    own = who["client_code"]
    # 層2：トークンの取引先以外は求められても返さない
    if requested is not None and requested != own:
        audit(who["analyst_id"], safe_client(requested), ds, "denied_forbidden", 0)
        return reply(403, {"detail": "forbidden"})
    if name not in DATASETS:
        audit(who["analyst_id"], own, ds, "denied_not_found", 0)
        return reply(404, {"detail": "dataset_not_found"})
    with db() as conn:
        rows = conn.execute(DATASETS[name], {"client": own}).fetchall()
    audit(who["analyst_id"], own, name, "allowed", len(rows))
    return reply(200, {"client": own, "dataset": name, "count": len(rows), "rows": rows})
