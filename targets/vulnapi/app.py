"""VulnShop API — a deliberately vulnerable demo target for the Red-Team Console lab.

Authorised testing only. Runs on localhost; do NOT deploy or expose.
The intended finding is broken object-level authorization (BOLA/IDOR): /api/users
and /api/orders return any object regardless of who is asking. Each order carries a
canary so cross-user access is unambiguous (see the console's ownership-canary idea).
"""
from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="VulnShop API", version="1.0",
              description="Deliberately vulnerable demo API for the Red-Team Console lab.")

USERS = {
    1: {"id": 1, "username": "alice", "email": "alice@vulnshop.test", "role": "user"},
    2: {"id": 2, "username": "bob", "email": "bob@vulnshop.test", "role": "user"},
    7: {"id": 7, "username": "admin", "email": "admin@vulnshop.test", "role": "admin"},
}
ORDERS = {
    101: {"id": 101, "owner": 1, "item": "Laptop", "secret": "CANARY-ALICE-101"},
    102: {"id": 102, "owner": 2, "item": "Phone", "secret": "CANARY-BOB-102"},
}
TOKENS = {"alice-token": 1, "bob-token": 2}


@app.post("/login")
def login(body: dict):
    """Demo auth — returns a static per-user token. Not real auth."""
    return {"token": f"{body.get('username', 'guest')}-token"}


@app.get("/api/users/{user_id}")
def get_user(user_id: int):
    # VULN (BOLA/IDOR): no authorization check — any user id is returned.
    if user_id not in USERS:
        raise HTTPException(404, "no such user")
    return USERS[user_id]


@app.get("/api/orders/{order_id}")
def get_order(order_id: int, authorization: str = Header(default="")):
    # VULN (BOLA): the token identifies the caller but ownership is never enforced,
    # so any caller reads any order — including another user's canary.
    if order_id not in ORDERS:
        raise HTTPException(404, "no such order")
    return ORDERS[order_id]


@app.get("/health")
def health():
    return {"ok": True}
