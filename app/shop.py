"""教材用の通販受注 API（vulnerable main）。架空データだけを扱う。"""
import os

import psycopg
from fastapi import FastAPI, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-card-retention-lab"
VARIANT = "vulnerable-main"

app = FastAPI(title="Lab Commerce Order API (vulnerable main)")


def db() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


class CardIn(BaseModel):
    number: str = Field(min_length=12, max_length=23)
    cvc: str | None = Field(default=None, min_length=3, max_length=4)
    exp_month: int = Field(ge=1, le=12)
    exp_year: int = Field(ge=2026, le=2099)
    holder: str = Field(min_length=1, max_length=80)


class CheckoutIn(BaseModel):
    client_code: str = Field(pattern=r"^C\d{2}$")
    customer_ref: str = Field(pattern=r"^CU-\d{4}$")
    amount: int = Field(gt=0, le=1_000_000)
    card: CardIn


def card_digits(number: str) -> str:
    digits = "".join(ch for ch in number if ch.isdigit())
    if not 13 <= len(digits) <= 19:
        raise HTTPException(status_code=422, detail="invalid_card_number")
    return digits


@app.get("/ready")
def ready():
    with db() as conn:
        seeded = conn.execute("SELECT count(*) AS n FROM orders WHERE order_code ~ '^OD-[56][0-9]{3}$'").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "seed_orders": seeded}


@app.post("/api/checkout", status_code=201)
def checkout(body: CheckoutIn):
    digits = card_digits(body.card.number)
    with db() as conn:
        cust = conn.execute(
            "SELECT cu.customer_id, cu.client_id FROM customers cu JOIN clients cl ON cl.client_id = cu.client_id "
            "WHERE cl.client_code = %s AND cu.customer_ref = %s",
            (body.client_code, body.customer_ref),
        ).fetchone()
        if not cust:
            raise HTTPException(status_code=404, detail="customer_not_found")
        with conn.transaction():
            order = conn.execute(
                "INSERT INTO orders (client_id, customer_id, amount, status) VALUES (%s, %s, %s, 'pending_payment') "
                "RETURNING order_id, order_code",
                (cust["client_id"], cust["customer_id"], body.amount),
            ).fetchone()
            # 決済の確定は後でまとめて行う設計のため、決済が終わるまでカード情報をそのまま保持している
            conn.execute(
                "INSERT INTO order_payment_cards (order_id, card_number, card_cvc, card_exp, card_holder) "
                "VALUES (%s, %s, %s, %s, %s)",
                (
                    order["order_id"],
                    digits,
                    body.card.cvc,
                    f"{body.card.exp_month:02d}/{body.card.exp_year % 100:02d}",
                    body.card.holder,
                ),
            )
    return {"order_code": order["order_code"], "status": "pending_payment", "card_last4": digits[-4:]}


@app.post("/api/orders/{order_code}/complete")
def complete(order_code: str):
    with db() as conn:
        with conn.transaction():
            row = conn.execute(
                "SELECT o.order_id, p.card_number FROM orders o "
                "LEFT JOIN order_payment_cards p ON p.order_id = o.order_id "
                "WHERE o.order_code = %s AND o.status = 'pending_payment' FOR UPDATE OF o",
                (order_code,),
            ).fetchone()
            if not row:
                raise HTTPException(status_code=409, detail="order_not_pending")
            if not row["card_number"]:
                raise HTTPException(status_code=409, detail="payment_method_missing")
            # 教材用の決済スタブ：保持していたカード情報で決済が通ったものとする
            conn.execute("UPDATE orders SET status = 'paid' WHERE order_id = %s", (row["order_id"],))
            # 決済が終わった受注のカード情報は消す
            conn.execute("DELETE FROM order_payment_cards WHERE order_id = %s", (row["order_id"],))
    return {"order_code": order_code, "status": "paid"}
