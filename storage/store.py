"""教材用の簡易オブジェクトストア（自作。実在するクラウド製品との互換性はない）。

バケットポリシー・オブジェクト ACL・公開アクセスのブロック・アクセスキー・
期限付きの署名 URL・アクセスログという概念だけを小さく模している。
このファイル（エンジン）自体は修正の対象ではなく、挙動は config/ の3つの設定で決まる。

  config/bucket_access.json   バケットごとの公開アクセスのブロック・ポリシー・既定の ACL
  config/access_keys.json     アクセスキーと、キーに付けた権限
  config/access_logging.json  データアクセスの記録を取るかどうか
"""
import fnmatch
import hashlib
import hmac
import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

SERVICE_NAME = "jusnity-lab-b2-07-object-store"
CONFIG_DIR = Path(os.environ.get("LAB_STORE_CONFIG_DIR", "/srv/lab-store/config"))
SEED_DIR = Path(os.environ.get("LAB_STORE_SEED_DIR", "/srv/lab-store/seed"))
ACCESS_LOG_PATH = Path(os.environ.get("LAB_STORE_ACCESS_LOG", "/var/log/lab-store/access.jsonl"))

MAX_SIGNED_TTL_SECONDS = 300  # これより先の期限を持つ署名は受け付けない
MAX_OBJECT_BYTES = 262144
MAX_KEY_LENGTH = 512
AUTH_PARAMS = ("X-Lab-KeyId", "X-Lab-Expires", "X-Lab-Signature")
CONTENT_TYPES = {".svg": "image/svg+xml", ".txt": "text/plain; charset=utf-8", ".bak": "text/plain; charset=utf-8"}
BASE_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
}

app = FastAPI(title="Lab Object Store", docs_url=None, redoc_url=None, openapi_url=None)


def _load_json(name: str) -> dict:
    return json.loads((CONFIG_DIR / name).read_text(encoding="utf-8"))


def _content_type_for(key: str) -> str:
    return CONTENT_TYPES.get(Path(key).suffix.lower(), "application/octet-stream")


class Store:
    def __init__(self) -> None:
        self.buckets: dict = _load_json("bucket_access.json")["buckets"]
        self.keys: dict = {k["key_id"]: k for k in _load_json("access_keys.json")["access_keys"]}
        self.logging_enabled: bool = _load_json("access_logging.json")["data_access_logging"]["enabled"] is True
        self.objects: dict = {}
        self.lock = threading.Lock()
        for bucket, cfg in self.buckets.items():
            base = SEED_DIR / bucket
            if not base.is_dir():
                continue
            for path in sorted(p for p in base.rglob("*") if p.is_file()):
                key = path.relative_to(base).as_posix()
                self.objects[(bucket, key)] = {
                    "body": path.read_bytes(),
                    "content_type": _content_type_for(key),
                    "acl": cfg.get("default_object_acl", "private"),
                }


store = Store()


def string_to_sign(method: str, path: str, expires: int) -> str:
    return f"{method}\n{path}\n{expires}"


def authenticate(request: Request, canonical_path: str):
    """戻り値は (キーの記録 or None, 失敗の (エラー名, 理由) or None, ログに残す主体)。

    署名のパラメーターが1つも無ければ匿名として扱う。1つでも付いていて検証に失敗した
    要求は、対象が公開されていても拒否する。
    """
    q = request.query_params
    present = [p for p in AUTH_PARAMS if p in q]
    if not present:
        return None, None, "anonymous"
    if len(present) != len(AUTH_PARAMS):
        return None, ("MalformedAuthorization", "malformed_authorization"), "unverified"
    record = store.keys.get(q["X-Lab-KeyId"])
    if record is None or record.get("status") != "active":
        return None, ("InvalidAccessKeyId", "invalid_access_key"), "unverified"
    if not re.fullmatch(r"[0-9]{1,12}", q["X-Lab-Expires"]):
        return None, ("MalformedAuthorization", "malformed_authorization"), "unverified"
    expires = int(q["X-Lab-Expires"])
    now = int(time.time())
    if expires < now:
        return None, ("ExpiredSignature", "expired_signature"), "unverified"
    if expires - now > MAX_SIGNED_TTL_SECONDS:
        return None, ("ExpiryTooLong", "expiry_too_long"), "unverified"
    expected = hmac.new(
        record["secret"].encode("utf-8"),
        string_to_sign(request.method, canonical_path, expires).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    presented = q["X-Lab-Signature"]
    # 形式を先に確かめる（ASCII 以外を含む文字列は compare_digest が例外を出すため）
    if not re.fullmatch(r"[0-9a-f]{64}", presented) or not hmac.compare_digest(expected, presented):
        return None, ("SignatureDoesNotMatch", "signature_mismatch"), "unverified"
    return record, None, record["key_id"]


def _statement_matches(statement: dict, action: str, resource: str) -> bool:
    if statement.get("effect") != "Allow":
        return False
    if not any(a in ("*", action) for a in statement.get("actions", [])):
        return False
    return any(fnmatch.fnmatchcase(resource, pattern) for pattern in statement.get("resources", []))


def authorize(record, action: str, bucket: str, key: str):
    """許可なら (True, 許可の根拠)、拒否なら (False, "no_matching_allow") を返す。"""
    cfg = store.buckets.get(bucket)
    resource = f"{bucket}/{key}" if key else bucket
    if cfg is not None:
        block = cfg.get("public_access_block", {})
        for statement in cfg.get("policy", {}).get("statements", []):
            is_public = statement.get("principal") == "*"
            if is_public and block.get("restrict_public_buckets") is True:
                continue  # 公開アクセスのブロックが有効なら、誰でも可のステートメントは効かない
            if not is_public and (record is None or statement.get("principal") != record["key_id"]):
                continue
            if _statement_matches(statement, action, resource):
                return True, "bucket_policy_public" if is_public else "bucket_policy"
        if action == "GetObject" and block.get("ignore_public_acls") is not True:
            obj = store.objects.get((bucket, key))
            if obj is not None and obj["acl"] == "public-read":
                return True, "object_acl_public"
    if record is not None:
        for statement in record.get("statements", []):
            if _statement_matches(statement, action, resource):
                return True, "key_policy"
    return False, "no_matching_allow"


def log_access(request: Request, action: str, bucket: str, key: str, principal: str, decision: str, reason: str, status: int) -> None:
    """署名・シークレット・クエリ文字列は記録しない。"""
    if not store.logging_enabled:
        return
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "request_id": uuid.uuid4().hex,
        "remote_addr": request.client.host if request.client else "",
        "method": request.method,
        "action": action,
        "bucket": bucket[:128],
        "key": key[:MAX_KEY_LENGTH],
        "principal": principal,
        "decision": decision,
        "reason": reason,
        "status": status,
    }
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    with store.lock:
        with ACCESS_LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line)


def error_response(status: int, code: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": code}, headers=BASE_HEADERS)


async def _read_limited_body(request: Request):
    chunks, total = [], 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_OBJECT_BYTES:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


@app.get("/ready")
def ready():
    return {"status": "ok", "service": SERVICE_NAME, "buckets": len(store.buckets)}


async def handle(request: Request, bucket: str, key: str):
    method = request.method
    if key == "":
        if method != "GET":
            return error_response(405, "MethodNotAllowed")
        action = "ListBucket"
    else:
        action = {"GET": "GetObject", "HEAD": "GetObject", "PUT": "PutObject", "DELETE": "DeleteObject"}[method]
    if len(key) > MAX_KEY_LENGTH:
        return error_response(400, "KeyTooLong")
    canonical_path = f"/{bucket}/{key}" if key else f"/{bucket}"

    record, failure, principal = authenticate(request, canonical_path)
    if failure is not None:
        code, reason = failure
        log_access(request, action, bucket, key, principal, "deny", reason, 403)
        return error_response(403, code)

    # 認可は対象の有無より先に判定する（権限の無い相手に、あるかないかを教えない）
    allowed, reason = authorize(record, action, bucket, key)
    if not allowed:
        log_access(request, action, bucket, key, principal, "deny", reason, 403)
        return error_response(403, "AccessDenied")

    if bucket not in store.buckets:
        log_access(request, action, bucket, key, principal, "allow", reason, 404)
        return error_response(404, "NoSuchBucket")

    if action == "ListBucket":
        prefix = request.query_params.get("prefix", "")
        with store.lock:
            keys = sorted(k for (b, k) in store.objects if b == bucket and k.startswith(prefix))
        log_access(request, action, bucket, key, principal, "allow", reason, 200)
        return JSONResponse({"bucket": bucket, "prefix": prefix, "keys": keys}, headers=BASE_HEADERS)

    if action == "GetObject":
        with store.lock:
            obj = store.objects.get((bucket, key))
        if obj is None:
            log_access(request, action, bucket, key, principal, "allow", reason, 404)
            return error_response(404, "NoSuchKey")
        log_access(request, action, bucket, key, principal, "allow", reason, 200)
        return Response(content=obj["body"], media_type=obj["content_type"], headers=BASE_HEADERS)

    if action == "PutObject":
        body = await _read_limited_body(request)
        if body is None:
            log_access(request, action, bucket, key, principal, "allow", reason, 413)
            return error_response(413, "EntityTooLarge")
        with store.lock:
            store.objects[(bucket, key)] = {
                "body": body,
                "content_type": _content_type_for(key),
                "acl": store.buckets[bucket].get("default_object_acl", "private"),
            }
        log_access(request, action, bucket, key, principal, "allow", reason, 200)
        return JSONResponse({"stored": f"{bucket}/{key}", "size_bytes": len(body)}, headers=BASE_HEADERS)

    with store.lock:
        existed = store.objects.pop((bucket, key), None) is not None
    status = 200 if existed else 404
    log_access(request, action, bucket, key, principal, "allow", reason, status)
    if not existed:
        return error_response(404, "NoSuchKey")
    return JSONResponse({"deleted": f"{bucket}/{key}"}, headers=BASE_HEADERS)


@app.api_route("/{bucket}", methods=["GET"])
async def bucket_root(request: Request, bucket: str):
    return await handle(request, bucket, "")


@app.api_route("/{bucket}/{key:path}", methods=["GET", "HEAD", "PUT", "DELETE"])
async def object_route(request: Request, bucket: str, key: str):
    return await handle(request, bucket, key)
