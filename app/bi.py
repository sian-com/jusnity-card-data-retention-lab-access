"""教材用の取引先向け BI ツール（vulnerable main）。架空データだけを扱う。"""
import os

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-card-retention-lab-bi"
VARIANT = "vulnerable-main"

app = FastAPI(title="Lab Client BI Tool (vulnerable main)")

# 取引先 C01 の分析担当者に発行したデモ用トークン（main では照合に使っていない）
BI_TOKENS = {
    "bi-token-c01-analyst": {"analyst_id": 11, "client_code": "C01"},
}

# データセット名と SQL の対応（取引先コードだけを受け取る）
DATASETS = {
    "orders": (
        "SELECT o.order_code, o.status, o.amount, o.created_at::date::text AS order_date, cu.customer_ref "
        "FROM orders o JOIN clients cl ON cl.client_id = o.client_id JOIN customers cu ON cu.customer_id = o.customer_id "
        "WHERE cl.client_code = %(client)s ORDER BY o.order_code"
    ),
    "customers": (
        "SELECT cu.customer_ref, cu.full_name, cu.phone, cu.email, cu.address, cu.region "
        "FROM customers cu JOIN clients cl ON cl.client_id = cu.client_id "
        "WHERE cl.client_code = %(client)s ORDER BY cu.customer_ref"
    ),
    "payment_cards": (
        "SELECT o.order_code, p.card_number, p.card_cvc, p.card_exp, p.card_holder "
        "FROM order_payment_cards p JOIN orders o ON o.order_id = p.order_id JOIN clients cl ON cl.client_id = o.client_id "
        "WHERE cl.client_code = %(client)s ORDER BY o.order_code"
    ),
    "app_settings": "SELECT setting_name, setting_value FROM app_settings ORDER BY setting_name",
}


def db() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


@app.get("/bi/health")
def health():
    return {"service": SERVICE_ID, "variant": VARIANT}


@app.get("/bi/api/datasets")
def list_datasets():
    return {"datasets": sorted(DATASETS)}


@app.get("/bi/api/datasets/{name}")
def get_dataset(name: str, client: str = "C01", authorization: str | None = Header(default=None)):
    # 開発中の名残：トークンが無くても通り、どの取引先コードを指定しても通る
    if name not in DATASETS:
        raise HTTPException(status_code=404, detail="dataset_not_found")
    with db() as conn:
        rows = conn.execute(DATASETS[name], {"client": client}).fetchall()
    return {"client": client, "dataset": name, "count": len(rows), "rows": rows}
