#!/usr/bin/env bash
# 脆弱性のある構成（main）で、4つの層の問題がそれぞれ成立することを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。対象はこの端末の 127.0.0.1 だけ。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18400}"
STORAGE_PORT="${LAB_STORAGE_PORT:-18401}"
BASE_URL="http://127.0.0.1:${PORT}"
STORAGE_URL="http://127.0.0.1:${STORAGE_PORT}"
NONCE="$(python3 -c 'import uuid; print(uuid.uuid4().hex[:12])')"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for readiness (${BASE_URL}/ready, ${STORAGE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  app_resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  sto_resp="$(curl -fsS -m 2 "${STORAGE_URL}/ready" 2>/dev/null || true)"
  if echo "$app_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-b2-07-frontdesk-app" and d.get("checkins_seeded")==4 else 1)' 2>/dev/null \
    && echo "$sto_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-b2-07-object-store" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-b2-07 (frontdesk-app / object-store) did not become ready on ${BASE_URL} and ${STORAGE_URL}" >&2
  exit 1
fi

echo "=== [1] Layer 1: storage access settings (anonymous listing and download, no app involved) ==="
code="$(curl -s -o "$TMP_DIR/list.json" -w '%{http_code}' -m 5 "${STORAGE_URL}/lab-guest-docs?list-type=2")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected anonymous listing of lab-guest-docs to return 200 on vulnerable main, got ${code}" >&2
  exit 1
fi
python3 - "$TMP_DIR/list.json" "$TMP_DIR/keys.txt" <<'PY'
import json, pathlib, sys
keys = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")).get("keys")
expected = sorted(
    [f"checkins/{cid}/{kind}.svg" for cid in ("1001", "1002", "2001", "2002") for kind in ("face", "id_document", "signature")]
    + [f"archive/0901/{kind}.svg" for kind in ("face", "id_document", "signature")]
)
if keys != expected:
    sys.exit(f"FAIL: anonymous listing did not enumerate the 15 seeded keys: {keys}")
pathlib.Path(sys.argv[2]).write_text("\n".join(keys) + "\n", encoding="utf-8")
PY
while IFS= read -r key; do
  code="$(curl -s -o "$TMP_DIR/obj.svg" -w '%{http_code}' -m 5 "${STORAGE_URL}/lab-guest-docs/${key}")"
  if [[ "$code" != "200" ]]; then
    echo "FAIL: expected anonymous GET of ${key} to return 200 on vulnerable main, got ${code}" >&2
    exit 1
  fi
  python3 - "$TMP_DIR/obj.svg" "$key" <<'PY'
import pathlib, sys
body = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
_prefix, cid, name = sys.argv[2].split("/")
marker = {"face.svg": "LAB-FACE-", "signature.svg": "LAB-SIGN-", "id_document.svg": "LAB-IDDOC-"}[name] + cid
if marker not in body or "架空データ" not in body:
    sys.exit(f"FAIL: {sys.argv[2]} did not return the expected fictional sample (marker {marker})")
PY
done < "$TMP_DIR/keys.txt"
# 対照：画像以外を置いたバケットは、同じ受け口でも匿名では取れない
code="$(curl -s -o "$TMP_DIR/backup.json" -w '%{http_code}' -m 5 "${STORAGE_URL}/lab-ops-backups/config/frontdesk-settings.bak")"
if [[ "$code" != "403" ]] || ! python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1], encoding="utf-8")) == {"error": "AccessDenied"} else 1)' "$TMP_DIR/backup.json"; then
  echo "FAIL: expected anonymous GET of lab-ops-backups to be denied with 403 AccessDenied, got ${code}" >&2
  exit 1
fi
docker compose exec -T storage python3 - <<'PY'
import json, sys
cfg = json.load(open("/srv/lab-store/config/bucket_access.json", encoding="utf-8"))["buckets"]["lab-guest-docs"]
public = [s["sid"] for s in cfg["policy"]["statements"] if s.get("principal") == "*"]
block = cfg["public_access_block"]
if public != ["PublicReadCheckinImages", "PublicListBucket"]:
    sys.exit(f"FAIL: expected the two public policy statements on vulnerable main, got {public}")
if cfg["default_object_acl"] != "public-read":
    sys.exit(f"FAIL: expected default_object_acl public-read on vulnerable main, got {cfg['default_object_acl']}")
if block != {"ignore_public_acls": False, "restrict_public_buckets": False}:
    sys.exit(f"FAIL: expected the public access block to be off on vulnerable main, got {block}")
PY
echo "REPRODUCED Layer 1: anonymous listing enumerated 15 keys and all 15 images were downloaded without any credential (the 3 archive objects are outside the public policy statement and were reachable through the public-read ACL alone). The other bucket stayed denied (403)."

echo "=== [2] Layer 2: application structure (permanent, credential-free image URLs) ==="
code="$(curl -s -o "$TMP_DIR/unauth.json" -w '%{http_code}' -m 5 "${BASE_URL}/api/checkins/1001")"
if [[ "$code" != "401" ]]; then
  echo "FAIL: expected the app API itself to require authentication (401), got ${code}" >&2
  exit 1
fi
curl -fsS -m 10 -H "Authorization: Bearer tok_frontdesk_north" "${BASE_URL}/api/checkins/1001" > "$TMP_DIR/detail.json"
python3 - "$TMP_DIR/detail.json" "$TMP_DIR/urls.txt" "$STORAGE_URL" <<'PY'
import json, pathlib, sys
from urllib.parse import urlsplit
detail = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
storage_url = sys.argv[3]
if (detail.get("checkin") or {}).get("guest_name") != "山田 太郎":
    sys.exit("FAIL: operator could not read check-in 1001")
images = detail.get("images") or []
if [i.get("kind") for i in images] != ["face", "signature", "id_document"]:
    sys.exit(f"FAIL: unexpected images {images}")
urls = []
for image in images:
    parts = urlsplit(image["url"])
    if f"{parts.scheme}://{parts.netloc}" != storage_url or parts.query or parts.fragment:
        sys.exit(f"FAIL: expected a bare object-store URL without signature or expiry, got {image['url']}")
    urls.append(image["url"])
pathlib.Path(sys.argv[2]).write_text("\n".join(urls) + "\n", encoding="utf-8")
PY
for marker_url in "LAB-FACE-1001:1" "LAB-SIGN-1001:2" "LAB-IDDOC-1001:3"; do
  marker="${marker_url%%:*}"
  url="$(sed -n "${marker_url#*:}p" "$TMP_DIR/urls.txt")"
  # トークンを持たない別の利用者として、渡された URL をそのまま開く
  code="$(curl -s -o "$TMP_DIR/img.svg" -w '%{http_code}' -m 5 "$url")"
  if [[ "$code" != "200" ]] || ! grep -q "$marker" "$TMP_DIR/img.svg"; then
    echo "FAIL: expected the URL handed out by the app to be fetchable without any credential (${url}), got ${code}" >&2
    exit 1
  fi
done
echo "REPRODUCED Layer 2: the app hands out 3 bare object-store URLs (no signature, no expiry); a client without any token fetched all 3 images."

echo "=== [3] Layer 3: access keys (the app key and an unused legacy key can do anything) ==="
docker compose exec -T -e LAB_NONCE="$NONCE" app python3 - <<'PY' > "$TMP_DIR/keys_probe.json"
import hashlib, hmac, json, os, time, urllib.error, urllib.request

BASE = "http://storage:9000"

def call(key_id, secret, method, path, body=None):
    expires = int(time.time()) + 60
    sig = hmac.new(secret.encode(), f"{method}\n{path}\n{expires}".encode(), hashlib.sha256).hexdigest()
    url = f"{BASE}{path}?X-Lab-KeyId={key_id}&X-Lab-Expires={expires}&X-Lab-Signature={sig}"
    req = urllib.request.Request(url, data=body, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return [r.status, r.read().decode("utf-8", "replace")]
    except urllib.error.HTTPError as e:
        return [e.code, e.read().decode("utf-8", "replace")]

app_key = (os.environ["STORAGE_ACCESS_KEY_ID"], os.environ["STORAGE_ACCESS_KEY_SECRET"])
legacy = ("labkey_legacy_batch", "labsecret_legacy_batch_demo_0002")
probe = f"/lab-guest-docs/checkins/_probe/{os.environ['LAB_NONCE']}.txt"
out = {
    "app_put": call(*app_key, "PUT", probe, b"lab probe"),
    "app_get_probe": call(*app_key, "GET", probe),
    "app_delete": call(*app_key, "DELETE", probe),
    "app_get_after_delete": call(*app_key, "GET", probe),
    "app_list": call(*app_key, "GET", "/lab-guest-docs"),
    "app_get_backup": call(*app_key, "GET", "/lab-ops-backups/config/frontdesk-settings.bak"),
    "legacy_list": call(*legacy, "GET", "/lab-guest-docs"),
    "legacy_get_backup": call(*legacy, "GET", "/lab-ops-backups/config/frontdesk-settings.bak"),
    "unknown_key": call("labkey_does_not_exist", "x", "GET", "/lab-guest-docs"),
}
print(json.dumps(out, ensure_ascii=False))
PY
python3 - "$TMP_DIR/keys_probe.json" <<'PY'
import json, pathlib, sys
r = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
def need(name, status, contains=None):
    got_status, got_body = r[name]
    if got_status != status or (contains is not None and contains not in got_body):
        sys.exit(f"FAIL: {name} expected {status} (containing {contains!r}), got {got_status}: {got_body[:120]}")
need("app_put", 200, "size_bytes")
need("app_get_probe", 200, "lab probe")
need("app_delete", 200, "deleted")
need("app_get_after_delete", 404, "NoSuchKey")
need("app_list", 200, "checkins/1001/face.svg")
need("app_get_backup", 200, "fictional-ops-backup-marker-b207")
need("legacy_list", 200, "checkins/1001/face.svg")
need("legacy_get_backup", 200, "fictional-ops-backup-marker-b207")
need("unknown_key", 403, "InvalidAccessKeyId")  # 対照：存在しないキーは拒否される
PY
echo "REPRODUCED Layer 3: the app key wrote and deleted a canary object, listed the bucket and read the unrelated backup bucket; the unused legacy key is still active with the same power."

echo "=== [4] Layer 4: monitoring (no data-access record exists for any of the requests above) ==="
docker compose exec -T storage python3 - <<'PY' > "$TMP_DIR/log_state.json"
import json, pathlib
p = pathlib.Path("/var/log/lab-store/access.jsonl")
enabled = json.load(open("/srv/lab-store/config/access_logging.json", encoding="utf-8"))["data_access_logging"]["enabled"]
lines = len(p.read_text(encoding="utf-8").splitlines()) if p.exists() else 0
print(json.dumps({"enabled": enabled, "dir_exists": p.parent.is_dir(), "lines": lines}))
PY
python3 - "$TMP_DIR/log_state.json" <<'PY'
import json, pathlib, sys
s = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if s != {"enabled": False, "dir_exists": True, "lines": 0}:
    sys.exit(f"FAIL: expected data-access logging to be off with zero recorded lines on vulnerable main, got {s}")
PY
echo "REPRODUCED Layer 4: data-access logging is disabled; 0 lines were recorded although this script sent more than 25 storage requests."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
