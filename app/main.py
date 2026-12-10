"""チェックイン受付デモ（教材用の自作アプリ。データはすべて架空）。

フロント担当者が、自分の施設のチェックイン記録と、預かった画像（顔写真・署名・
本人確認書類の見本）を確認するための小さな API。画像の実体はオブジェクトストアにある。
"""
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Optional
from urllib.parse import quote

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

SERVICE_NAME = "jusnity-lab-b2-07-frontdesk-app"
VARIANT = "hardened-solution"
STORAGE_SERVICE_NAME = "jusnity-lab-b2-07-object-store"

STORAGE_INTERNAL_BASE = os.environ["STORAGE_INTERNAL_BASE"].rstrip("/")
STORAGE_PUBLIC_BASE = os.environ["STORAGE_PUBLIC_BASE"].rstrip("/")
GUEST_DOCS_BUCKET = os.environ.get("GUEST_DOCS_BUCKET", "lab-guest-docs")
STORAGE_ACCESS_KEY_ID = os.environ["STORAGE_ACCESS_KEY_ID"]
STORAGE_ACCESS_KEY_SECRET = os.environ["STORAGE_ACCESS_KEY_SECRET"]
# 利用者へ渡す署名付き URL の寿命。オブジェクトストア側の上限（300秒）を超えない範囲に丸める
SIGNED_URL_TTL_SECONDS = max(1, min(300, int(os.environ.get("SIGNED_URL_TTL_SECONDS", "60"))))

SEED_DIR = Path(__file__).parent / "seed"
OPERATORS = json.loads((SEED_DIR / "operators.json").read_text(encoding="utf-8"))
CHECKINS = {c["checkin_id"]: c for c in json.loads((SEED_DIR / "checkins.json").read_text(encoding="utf-8"))}
IMAGE_KINDS = ("face", "signature", "id_document")

app = FastAPI(title="Front Desk Check-in Demo", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def no_store(request: Request, call_next):
    """期限付きの URL や氏名を含む応答を、途中のキャッシュに残させない。"""
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


def signed_url(base: str, method: str, path: str, ttl_seconds: int) -> str:
    """オブジェクトストアが検証できる期限付きの署名を付けた URL を作る。"""
    expires = int(time.time()) + ttl_seconds
    signature = hmac.new(
        STORAGE_ACCESS_KEY_SECRET.encode("utf-8"),
        f"{method}\n{path}\n{expires}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return (
        f"{base}{path}?X-Lab-KeyId={quote(STORAGE_ACCESS_KEY_ID, safe='')}"
        f"&X-Lab-Expires={expires}&X-Lab-Signature={signature}"
    )


def object_path(key: str) -> str:
    return f"/{GUEST_DOCS_BUCKET}/{key}"


def head_object(key: str) -> dict:
    """アプリのキーで署名した HEAD で、画像の大きさと種類を確かめる。"""
    req = urllib.request.Request(signed_url(STORAGE_INTERNAL_BASE, "HEAD", object_path(key), 30), method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return {
                "content_type": resp.headers.get("Content-Type", ""),
                "size_bytes": int(resp.headers.get("Content-Length", "0")),
            }
    except (urllib.error.URLError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="storage_unavailable") from exc


def authenticate_operator(authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    for operator in OPERATORS:
        if hmac.compare_digest(operator["api_token"].encode("utf-8"), token.encode("utf-8")):
            return operator
    raise HTTPException(status_code=401, detail="authentication_required")


@app.get("/ready")
def ready():
    try:
        with urllib.request.urlopen(f"{STORAGE_INTERNAL_BASE}/ready", timeout=3) as resp:
            storage_ok = json.loads(resp.read().decode("utf-8")).get("service") == STORAGE_SERVICE_NAME
    except (urllib.error.URLError, ValueError):
        storage_ok = False
    if not storage_ok:
        return JSONResponse(status_code=503, content={"status": "storage_unavailable", "service": SERVICE_NAME})
    return {"status": "ok", "service": SERVICE_NAME, "variant": VARIANT, "checkins_seeded": len(CHECKINS)}


@app.get("/api/checkins")
def list_checkins(authorization: Optional[str] = Header(default=None)):
    operator = authenticate_operator(authorization)
    rows = [
        {"checkin_id": c["checkin_id"], "guest_name": c["guest_name"], "checked_in_on": c["checked_in_on"]}
        for c in sorted(CHECKINS.values(), key=lambda c: c["checkin_id"])
        if c["facility_id"] == operator["facility_id"]
    ]
    return {
        "facility": {"facility_id": operator["facility_id"], "facility_name": operator["facility_name"]},
        "checkins": rows,
    }


@app.get("/api/checkins/{checkin_id}")
def checkin_detail(checkin_id: int, authorization: Optional[str] = Header(default=None)):
    operator = authenticate_operator(authorization)
    checkin = CHECKINS.get(checkin_id)
    if checkin is None or checkin["facility_id"] != operator["facility_id"]:
        raise HTTPException(status_code=403, detail="forbidden_or_not_found")

    images = []
    for kind in IMAGE_KINDS:
        key = checkin["images"][kind]
        meta = head_object(key)
        images.append(
            {
                "kind": kind,
                "content_type": meta["content_type"],
                "size_bytes": meta["size_bytes"],
                # 認証と施設の照合を通った担当者にだけ、この画像1枚・GET 専用・短い期限の署名付き URL を渡す
                "url": signed_url(STORAGE_PUBLIC_BASE, "GET", object_path(key), SIGNED_URL_TTL_SECONDS),
                "expires_in": SIGNED_URL_TTL_SECONDS,
            }
        )
    return {
        "checkin": {
            "checkin_id": checkin["checkin_id"],
            "facility_id": checkin["facility_id"],
            "guest_name": checkin["guest_name"],
            "reservation_code": checkin["reservation_code"],
            "checked_in_on": checkin["checked_in_on"],
        },
        "images": images,
    }
