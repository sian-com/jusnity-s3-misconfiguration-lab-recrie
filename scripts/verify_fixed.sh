#!/usr/bin/env bash
# 修正済みの構成（solution）で、4つの層の修正を別々に確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。対象はこの端末の 127.0.0.1 だけ。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18400}"
STORAGE_PORT="${LAB_STORAGE_PORT:-18401}"
BASE_URL="http://127.0.0.1:${PORT}"
STORAGE_URL="http://127.0.0.1:${STORAGE_PORT}"
NONCE="$(python3 -c 'import uuid; print(uuid.uuid4().hex[:12])')"
APP_KEY_ID="labkey_frontdesk_app"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
EXPECTED_LOG="$TMP_DIR/expected_log.tsv"
: > "$EXPECTED_LOG"

# この検査が送ったオブジェクトストアへの要求を、送った順に控える（層4で記録と1対1で突き合わせる）
# 引数：method action bucket key principal decision reason status
expect_log() {
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@" >> "$EXPECTED_LOG"
}

body_is_error() {
  python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1], encoding="utf-8")) == {sys.argv[2]: sys.argv[3]} else 1)' "$1" "$2" "$3"
}

# 引数：オブジェクトストアのパス（クエリ付きでよい） 期待するエラー名 [curl の追加引数...]
storage_denied() {
  local path="$1" want="$2" code
  shift 2
  code="$(curl -s "$@" -o "$TMP_DIR/deny.json" -w '%{http_code}' -m 5 "${STORAGE_URL}${path}")"
  if [[ "$code" != "403" ]] || ! body_is_error "$TMP_DIR/deny.json" error "$want"; then
    echo "FAIL: expected 403 ${want} for ${path}, got ${code}: $(head -c 160 "$TMP_DIR/deny.json")" >&2
    exit 1
  fi
}

# 引数：受付 API のパス 期待する状態 期待する detail [トークン]
api_rejected() {
  local path="$1" want_code="$2" want_detail="$3" token="${4:-}" code
  if [[ -n "$token" ]]; then
    code="$(curl -s -o "$TMP_DIR/api_err.json" -w '%{http_code}' -m 5 -H "Authorization: Bearer ${token}" "${BASE_URL}${path}")"
  else
    code="$(curl -s -o "$TMP_DIR/api_err.json" -w '%{http_code}' -m 5 "${BASE_URL}${path}")"
  fi
  if [[ "$code" != "$want_code" ]] || ! body_is_error "$TMP_DIR/api_err.json" detail "$want_detail"; then
    echo "FAIL: expected ${want_code} ${want_detail} for ${path} (token='${token}'), got ${code}: $(head -c 160 "$TMP_DIR/api_err.json")" >&2
    exit 1
  fi
}

read_access_log() {
  docker compose exec -T storage python3 -c 'import pathlib,sys; p=pathlib.Path("/var/log/lab-store/access.jsonl"); sys.stdout.write(p.read_text(encoding="utf-8") if p.exists() else "")'
}

echo "=== [0] Waiting for readiness (${BASE_URL}/ready, ${STORAGE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  app_resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  sto_resp="$(curl -fsS -m 2 "${STORAGE_URL}/ready" 2>/dev/null || true)"
  if echo "$app_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-b2-07-frontdesk-app" and d.get("variant")=="hardened-solution" and d.get("checkins_seeded")==4 else 1)' 2>/dev/null \
    && echo "$sto_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-b2-07-object-store" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lab-b2-07 (frontdesk-app hardened-solution / object-store) did not become ready on ${BASE_URL} and ${STORAGE_URL}" >&2
  exit 1
fi

app_cid="$(docker compose ps -q app)"
sto_cid="$(docker compose ps -q storage)"
python3 - "$app_cid" "$sto_cid" "$PORT" "$STORAGE_PORT" <<'PY'
import json, subprocess, sys

app_cid, sto_cid, port, storage_port = sys.argv[1:5]
if not app_cid or not sto_cid:
    sys.exit("FAIL: app or storage container not found in this compose project")
for label, cid, cport, hport in (("app", app_cid, "8000/tcp", port), ("storage", sto_cid, "9000/tcp", storage_port)):
    out = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"FAIL: docker inspect failed for {label}: {out.stderr.strip()}")
    published = {k: v for k, v in json.loads(out.stdout).items() if v}
    if published != {cport: [{"HostIp": "127.0.0.1", "HostPort": hport}]}:
        sys.exit(f"FAIL: {label} is not published strictly on 127.0.0.1:{hport}: {published}")
PY
for svc in app storage; do
  pid1_uid="$(docker compose exec -T "$svc" python3 -c 'print([l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0])')"
  if [[ -z "$pid1_uid" || "$pid1_uid" == "0" ]]; then
    echo "FAIL: ${svc} PID 1 is running as root (uid=${pid1_uid})" >&2
    exit 1
  fi
done
echo "PASS [0]: both services are this lab, published on 127.0.0.1 only, and run as non-root."

start_lines="$(read_access_log | wc -l | tr -d ' ')"

echo "=== [1] Layer 1: storage access settings (anonymous download and listing are denied) ==="
GUEST_KEYS=()
for cid in 1001 1002 2001 2002; do
  for kind in face signature id_document; do
    GUEST_KEYS+=("checkins/${cid}/${kind}.svg")
  done
done
for kind in face signature id_document; do
  GUEST_KEYS+=("archive/0901/${kind}.svg")
done
for key in "${GUEST_KEYS[@]}"; do
  storage_denied "/lab-guest-docs/${key}" AccessDenied
  expect_log GET GetObject lab-guest-docs "$key" anonymous deny no_matching_allow 403
done
for list_path in "/lab-guest-docs" "/lab-guest-docs/" "/lab-guest-docs?list-type=2" "/lab-guest-docs?prefix=checkins/"; do
  storage_denied "$list_path" AccessDenied
  expect_log GET ListBucket lab-guest-docs "" anonymous deny no_matching_allow 403
done
# 形を変えた要求：無いキー（有無を教えない）、エンコードした表記、../ を残した表記、HEAD、別のバケット、無いバケット
storage_denied "/lab-guest-docs/checkins/9999/none-${NONCE}.svg" AccessDenied
expect_log GET GetObject lab-guest-docs "checkins/9999/none-${NONCE}.svg" anonymous deny no_matching_allow 403
storage_denied "/lab-guest-docs/checkins/1001/%66ace.svg" AccessDenied
expect_log GET GetObject lab-guest-docs "checkins/1001/face.svg" anonymous deny no_matching_allow 403
storage_denied "/lab-guest-docs/archive/../checkins/1001/face.svg" AccessDenied --path-as-is
expect_log GET GetObject lab-guest-docs "archive/../checkins/1001/face.svg" anonymous deny no_matching_allow 403
head_code="$(curl -s -I -o /dev/null -w '%{http_code}' -m 5 "${STORAGE_URL}/lab-guest-docs/checkins/1001/id_document.svg")"
if [[ "$head_code" != "403" ]]; then
  echo "FAIL: expected anonymous HEAD to return 403, got ${head_code}" >&2
  exit 1
fi
expect_log HEAD GetObject lab-guest-docs "checkins/1001/id_document.svg" anonymous deny no_matching_allow 403
storage_denied "/lab-ops-backups/config/frontdesk-settings.bak" AccessDenied
expect_log GET GetObject lab-ops-backups "config/frontdesk-settings.bak" anonymous deny no_matching_allow 403
storage_denied "/lab-ops-backups" AccessDenied
expect_log GET ListBucket lab-ops-backups "" anonymous deny no_matching_allow 403
storage_denied "/lab-none-${NONCE}/checkins/1001/face.svg" AccessDenied
expect_log GET GetObject "lab-none-${NONCE}" "checkins/1001/face.svg" anonymous deny no_matching_allow 403

# Compose のネットワークの内側（app コンテナ）から資格情報なしで取りに行っても同じく拒否される
docker compose exec -T app python3 - <<'PY' > "$TMP_DIR/inner_anon.json"
import json, urllib.error, urllib.request

def get(path):
    try:
        with urllib.request.urlopen(f"http://storage:9000{path}", timeout=5) as r:
            return [r.status, r.read().decode("utf-8", "replace")]
    except urllib.error.HTTPError as e:
        return [e.code, e.read().decode("utf-8", "replace")]

print(json.dumps({"ready": get("/ready"), "object": get("/lab-guest-docs/checkins/2002/id_document.svg"), "list": get("/lab-guest-docs")}))
PY
python3 - "$TMP_DIR/inner_anon.json" <<'PY'
import json, pathlib, sys
r = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if r["ready"][0] != 200 or "jusnity-lab-b2-07-object-store" not in r["ready"][1]:
    sys.exit(f"FAIL: inner probe could not reach the object store (control): {r['ready']}")
for name in ("object", "list"):
    if r[name][0] != 403 or json.loads(r[name][1]) != {"error": "AccessDenied"}:
        sys.exit(f"FAIL: inner anonymous {name} expected 403 AccessDenied, got {r[name]}")
PY
expect_log GET GetObject lab-guest-docs "checkins/2002/id_document.svg" anonymous deny no_matching_allow 403
expect_log GET ListBucket lab-guest-docs "" anonymous deny no_matching_allow 403

# 設定の読み戻し：公開アクセスのブロックが有効だと、誰でも可のポリシーや公開 ACL が残っていても挙動には出ない。
# そこで3つの設定（ポリシー・既定の ACL・ブロック）を1つずつ読み戻して確かめる
docker compose exec -T storage python3 - <<'PY'
import json, sys
buckets = json.load(open("/srv/lab-store/config/bucket_access.json", encoding="utf-8"))["buckets"]
if sorted(buckets) != ["lab-guest-docs", "lab-ops-backups"]:
    sys.exit(f"FAIL: unexpected buckets {sorted(buckets)}")
for name, cfg in buckets.items():
    block = cfg.get("public_access_block", {})
    if block.get("ignore_public_acls") is not True or block.get("restrict_public_buckets") is not True:
        sys.exit(f"FAIL: public access block is not fully enabled on {name}: {block}")
    public = [s for s in cfg.get("policy", {}).get("statements", []) if s.get("principal") == "*"]
    if public:
        sys.exit(f"FAIL: {name} still has a policy statement for everyone: {public}")
    if cfg.get("default_object_acl") != "private":
        sys.exit(f"FAIL: {name} default_object_acl is {cfg.get('default_object_acl')!r}, expected 'private'")
PY
echo "PASS [1]: 15 images, 4 listing forms and 7 variant requests were denied anonymously (403 AccessDenied) from the host and from inside the compose network; no public statement, no public ACL, block enabled."

echo "=== [2] Layer 2: application structure (short-lived signed URLs handed only to the right operator) ==="
api_rejected "/api/checkins" 401 authentication_required
api_rejected "/api/checkins/1001" 401 authentication_required
api_rejected "/api/checkins/1001" 401 authentication_required "tok_invalid_${NONCE}"
curl -fsS -m 5 -H "Authorization: Bearer tok_frontdesk_north" "${BASE_URL}/api/checkins" > "$TMP_DIR/list_north.json"
curl -fsS -m 5 -H "Authorization: Bearer tok_frontdesk_south" "${BASE_URL}/api/checkins" > "$TMP_DIR/list_south.json"
curl -fsS -m 10 -D "$TMP_DIR/detail_hdr.txt" -H "Authorization: Bearer tok_frontdesk_north" "${BASE_URL}/api/checkins/1001" > "$TMP_DIR/detail.json"
for kind in face signature id_document; do
  expect_log HEAD GetObject lab-guest-docs "checkins/1001/${kind}.svg" "$APP_KEY_ID" allow key_policy 200
done
python3 - "$TMP_DIR" "$STORAGE_URL" "$APP_KEY_ID" <<'PY'
import json, pathlib, re, sys, time
from urllib.parse import parse_qsl, urlsplit

tmp = pathlib.Path(sys.argv[1])
storage_url, app_key_id = sys.argv[2], sys.argv[3]
north = json.loads((tmp / "list_north.json").read_text(encoding="utf-8"))
south = json.loads((tmp / "list_south.json").read_text(encoding="utf-8"))
if [c["checkin_id"] for c in north["checkins"]] != [1001, 1002] or [c["checkin_id"] for c in south["checkins"]] != [2001, 2002]:
    sys.exit(f"FAIL: operators do not see exactly their own facility's check-ins: {north} / {south}")
if "cache-control: no-store" not in (tmp / "detail_hdr.txt").read_text(encoding="utf-8").lower():
    sys.exit("FAIL: check-in detail response is missing Cache-Control: no-store")

raw = (tmp / "detail.json").read_text(encoding="utf-8")
detail = json.loads(raw)
if detail["checkin"].get("guest_name") != "山田 太郎" or detail["checkin"].get("reservation_code") != "RSV-DEMO-1001":
    sys.exit("FAIL: operator could not read check-in 1001")
if "labsecret" in raw:
    sys.exit("FAIL: the access key secret leaked into the API response")
images = detail["images"]
if [i["kind"] for i in images] != ["face", "signature", "id_document"]:
    sys.exit(f"FAIL: unexpected image kinds {[i['kind'] for i in images]}")
now = int(time.time())
urls, tampered = [], []
for image in images:
    parts = urlsplit(image["url"])
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    want_path = f"/lab-guest-docs/checkins/1001/{image['kind']}.svg"
    if f"{parts.scheme}://{parts.netloc}" != storage_url or parts.path != want_path:
        sys.exit(f"FAIL: image URL does not point at this lab's object store: {image['url']}")
    if sorted(query) != ["X-Lab-Expires", "X-Lab-KeyId", "X-Lab-Signature"]:
        sys.exit(f"FAIL: image URL is not a signed URL (query keys {sorted(query)})")
    if query["X-Lab-KeyId"] != app_key_id or not re.fullmatch(r"[0-9a-f]{64}", query["X-Lab-Signature"]):
        sys.exit(f"FAIL: unexpected key id or signature format in {image['url']}")
    expires = int(query["X-Lab-Expires"])
    # 端末とコンテナの時計のずれを5秒まで見込む
    if not (now - 5 < expires <= now + 300 + 5):
        sys.exit(f"FAIL: signed URL expiry {expires} is not within 300 seconds from now ({now})")
    if image.get("expires_in") != 60 or image.get("size_bytes", 0) <= 0 or image.get("content_type") != "image/svg+xml":
        sys.exit(f"FAIL: unexpected image metadata {image}")
    base = f"{storage_url}{parts.path}"
    sig = query["X-Lab-Signature"]
    q = lambda e, s: f"X-Lab-KeyId={query['X-Lab-KeyId']}&X-Lab-Expires={e}&X-Lab-Signature={s}"
    urls.append(image["url"])
    flipped = sig[:-1] + ("0" if sig[-1] != "0" else "1")
    other = f"/lab-guest-docs/checkins/1002/{image['kind']}.svg"
    tampered.append(f"SignatureDoesNotMatch\tsignature_mismatch\t{parts.path}\t{base}?{q(expires, flipped)}")
    tampered.append(f"SignatureDoesNotMatch\tsignature_mismatch\t{other}\t{storage_url}{other}?{q(expires, sig)}")
    tampered.append(f"SignatureDoesNotMatch\tsignature_mismatch\t{parts.path}\t{base}?{q(expires + 1, sig)}")
first = urlsplit(urls[0])
tampered.append(f"MalformedAuthorization\tmalformed_authorization\t{first.path}\t{storage_url}{first.path}?X-Lab-KeyId={app_key_id}&X-Lab-Expires={now + 60}")
# 署名の欄に16進数でない文字（ASCII 以外）を入れても、エラーにならず同じ 403 で拒否される
tampered.append(f"SignatureDoesNotMatch\tsignature_mismatch\t{first.path}\t{storage_url}{first.path}?X-Lab-KeyId={app_key_id}&X-Lab-Expires={now + 60}&X-Lab-Signature=%E3%81%82%E3%81%84")
(tmp / "urls.txt").write_text("\n".join(urls) + "\n", encoding="utf-8")
(tmp / "tampered.tsv").write_text("\n".join(tampered) + "\n", encoding="utf-8")
PY
for marker_line in "LAB-FACE-1001:1:face" "LAB-SIGN-1001:2:signature" "LAB-IDDOC-1001:3:id_document"; do
  marker="${marker_line%%:*}"
  rest="${marker_line#*:}"
  url="$(sed -n "${rest%%:*}p" "$TMP_DIR/urls.txt")"
  code="$(curl -s -D "$TMP_DIR/img_hdr.txt" -o "$TMP_DIR/img.svg" -w '%{http_code}' -m 5 "$url")"
  if [[ "$code" != "200" ]] || ! grep -q "$marker" "$TMP_DIR/img.svg" || ! grep -qi '^cache-control: no-store' "$TMP_DIR/img_hdr.txt"; then
    echo "FAIL: the signed URL handed to the operator did not return the image ${marker} with no-store (got ${code})" >&2
    exit 1
  fi
  expect_log GET GetObject lab-guest-docs "checkins/1001/${rest#*:}.svg" "$APP_KEY_ID" allow key_policy 200
done
# 渡された URL を書き換える：署名の1文字、別の画像への付け替え、期限の延長、署名の欠落、16進数でない署名
while IFS=$'\t' read -r want reason path url; do
  code="$(curl -s -o "$TMP_DIR/deny.json" -w '%{http_code}' -m 5 "$url")"
  if [[ "$code" != "403" ]] || ! body_is_error "$TMP_DIR/deny.json" error "$want"; then
    echo "FAIL: expected a tampered signed URL (${path}) to return 403 ${want}, got ${code}" >&2
    exit 1
  fi
  expect_log GET GetObject lab-guest-docs "${path#/lab-guest-docs/}" unverified deny "$reason" 403
done < "$TMP_DIR/tampered.tsv"
# GET 用の署名は HEAD には使えない
head_code="$(curl -s -I -o /dev/null -w '%{http_code}' -m 5 "$(sed -n 1p "$TMP_DIR/urls.txt")")"
if [[ "$head_code" != "403" ]]; then
  echo "FAIL: expected a GET-signed URL used with HEAD to return 403, got ${head_code}" >&2
  exit 1
fi
expect_log HEAD GetObject lab-guest-docs "checkins/1001/face.svg" unverified deny signature_mismatch 403

# 期限の強制：アプリ自身の署名関数で、期限切れ・上限超え・上限ちょうどの URL を作って確かめる（待ち時間に頼らない）
docker compose exec -T app python3 - <<'PY' > "$TMP_DIR/expiry.json"
import json, urllib.error, urllib.request
from main import STORAGE_INTERNAL_BASE, object_path, signed_url

def get(ttl):
    url = signed_url(STORAGE_INTERNAL_BASE, "GET", object_path("checkins/1001/face.svg"), ttl)
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return [r.status, r.read().decode("utf-8", "replace")]
    except urllib.error.HTTPError as e:
        return [e.code, e.read().decode("utf-8", "replace")]

print(json.dumps({"expired": get(-2), "too_long": get(3600), "just_over": get(310), "at_limit": get(300)}))
PY
python3 - "$TMP_DIR/expiry.json" <<'PY'
import json, pathlib, sys
r = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
def need(name, status, error=None, contains=None):
    got_status, got_body = r[name]
    ok = got_status == status
    if error is not None:
        ok = ok and json.loads(got_body) == {"error": error}
    if contains is not None:
        ok = ok and contains in got_body
    if not ok:
        sys.exit(f"FAIL: {name} expected {status} {error or contains}, got {got_status}: {got_body[:120]}")
need("expired", 403, error="ExpiredSignature")
need("too_long", 403, error="ExpiryTooLong")
need("just_over", 403, error="ExpiryTooLong")
need("at_limit", 200, contains="LAB-FACE-1001")
PY
expect_log GET GetObject lab-guest-docs "checkins/1001/face.svg" unverified deny expired_signature 403
expect_log GET GetObject lab-guest-docs "checkins/1001/face.svg" unverified deny expiry_too_long 403
expect_log GET GetObject lab-guest-docs "checkins/1001/face.svg" unverified deny expiry_too_long 403
expect_log GET GetObject lab-guest-docs "checkins/1001/face.svg" "$APP_KEY_ID" allow key_policy 200

# 別の施設の担当者と、無いチェックイン番号には、署名付き URL を1つも渡さない（同じ 403）
api_rejected "/api/checkins/1001" 403 forbidden_or_not_found tok_frontdesk_south
api_rejected "/api/checkins/2001" 403 forbidden_or_not_found tok_frontdesk_north
api_rejected "/api/checkins/9999" 403 forbidden_or_not_found tok_frontdesk_north
curl -fsS -m 10 -H "Authorization: Bearer tok_frontdesk_south" "${BASE_URL}/api/checkins/2001" > "$TMP_DIR/detail_south.json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); sys.exit(0 if d["checkin"]["guest_name"]=="鈴木 一郎" and len(d["images"])==3 else 1)' "$TMP_DIR/detail_south.json" \
  || { echo "FAIL: the other facility's operator could not read their own check-in 2001" >&2; exit 1; }
for kind in face signature id_document; do
  expect_log HEAD GetObject lab-guest-docs "checkins/2001/${kind}.svg" "$APP_KEY_ID" allow key_policy 200
done
echo "PASS [2]: operators get 3 signed URLs (expiry within 300s, no-store) that return the right images; 11 tampered URLs, a method swap, expired and over-long signatures were all denied; other-facility and unknown check-ins get 403."

echo "=== [3] Layer 3: access keys (the app key can only read check-in images; the legacy key is gone) ==="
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
nonce = os.environ["LAB_NONCE"]
face = "/lab-guest-docs/checkins/1001/face.svg"
out = [
    ["app_get", call(*app_key, "GET", face)],
    ["app_head", call(*app_key, "HEAD", face)],
    ["app_put", call(*app_key, "PUT", f"/lab-guest-docs/checkins/_probe/{nonce}.txt", b"lab probe")],
    ["app_delete", call(*app_key, "DELETE", f"/lab-guest-docs/checkins/_probe/{nonce}.txt")],
    ["app_list", call(*app_key, "GET", "/lab-guest-docs")],
    ["app_get_archive", call(*app_key, "GET", "/lab-guest-docs/archive/0901/face.svg")],
    ["app_get_backup", call(*app_key, "GET", "/lab-ops-backups/config/frontdesk-settings.bak")],
    ["app_list_backup", call(*app_key, "GET", "/lab-ops-backups")],
    ["app_put_backup", call(*app_key, "PUT", f"/lab-ops-backups/config/_probe-{nonce}.txt", b"lab probe")],
    ["legacy_get", call(*legacy, "GET", face)],
    ["legacy_list", call(*legacy, "GET", "/lab-guest-docs")],
    ["unknown_list", call("labkey_does_not_exist", "x", "GET", "/lab-guest-docs")],
]
print(json.dumps({"key_id": app_key[0], "results": out}, ensure_ascii=False))
PY
python3 - "$TMP_DIR/keys_probe.json" "$APP_KEY_ID" <<'PY'
import json, pathlib, sys
probe = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if probe["key_id"] != sys.argv[2]:
    sys.exit(f"FAIL: the app container uses an unexpected key id {probe['key_id']}")
r = dict(probe["results"])
if len(r) != 12:
    sys.exit(f"FAIL: probe returned {len(r)} results, expected 12")
if r["app_get"][0] != 200 or "LAB-FACE-1001" not in r["app_get"][1]:
    sys.exit(f"FAIL: the app key can no longer read a check-in image (normal path broken): {r['app_get']}")
if r["app_head"][0] != 200:
    sys.exit(f"FAIL: the app key can no longer HEAD a check-in image (normal path broken): {r['app_head']}")
for name in ("app_put", "app_delete", "app_list", "app_get_archive", "app_get_backup", "app_list_backup", "app_put_backup"):
    if r[name][0] != 403 or json.loads(r[name][1]) != {"error": "AccessDenied"}:
        sys.exit(f"FAIL: {name} expected 403 AccessDenied, got {r[name][0]}: {r[name][1][:120]}")
for name in ("legacy_get", "legacy_list", "unknown_list"):
    if r[name][0] != 403 or json.loads(r[name][1]) != {"error": "InvalidAccessKeyId"}:
        sys.exit(f"FAIL: {name} expected 403 InvalidAccessKeyId, got {r[name][0]}: {r[name][1][:120]}")
PY
expect_log GET GetObject lab-guest-docs "checkins/1001/face.svg" "$APP_KEY_ID" allow key_policy 200
expect_log HEAD GetObject lab-guest-docs "checkins/1001/face.svg" "$APP_KEY_ID" allow key_policy 200
expect_log PUT PutObject lab-guest-docs "checkins/_probe/${NONCE}.txt" "$APP_KEY_ID" deny no_matching_allow 403
expect_log DELETE DeleteObject lab-guest-docs "checkins/_probe/${NONCE}.txt" "$APP_KEY_ID" deny no_matching_allow 403
expect_log GET ListBucket lab-guest-docs "" "$APP_KEY_ID" deny no_matching_allow 403
expect_log GET GetObject lab-guest-docs "archive/0901/face.svg" "$APP_KEY_ID" deny no_matching_allow 403
expect_log GET GetObject lab-ops-backups "config/frontdesk-settings.bak" "$APP_KEY_ID" deny no_matching_allow 403
expect_log GET ListBucket lab-ops-backups "" "$APP_KEY_ID" deny no_matching_allow 403
expect_log PUT PutObject lab-ops-backups "config/_probe-${NONCE}.txt" "$APP_KEY_ID" deny no_matching_allow 403
expect_log GET GetObject lab-guest-docs "checkins/1001/face.svg" unverified deny invalid_access_key 403
expect_log GET ListBucket lab-guest-docs "" unverified deny invalid_access_key 403
expect_log GET ListBucket lab-guest-docs "" unverified deny invalid_access_key 403
docker compose exec -T storage python3 - "$APP_KEY_ID" <<'PY'
import json, sys
keys = json.load(open("/srv/lab-store/config/access_keys.json", encoding="utf-8"))["access_keys"]
active = [k for k in keys if k.get("status") == "active"]
if [k["key_id"] for k in active] != [sys.argv[1]]:
    sys.exit(f"FAIL: expected exactly one active key ({sys.argv[1]}), got {[k['key_id'] for k in active]}")
for st in active[0]["statements"]:
    if st.get("actions") != ["GetObject"] or not st.get("resources") or any(not res.startswith("lab-guest-docs/checkins/") for res in st["resources"]):
        sys.exit(f"FAIL: the app key is not limited to GetObject under lab-guest-docs/checkins/: {st}")
PY
echo "PASS [3]: the app key reads check-in images (200) but 7 other operations were denied (403 AccessDenied); the legacy key and an unknown key were rejected (403 InvalidAccessKeyId); exactly one narrowly scoped key is active."

echo "=== [4] Layer 4: monitoring (every storage request of this run is recorded 1-to-1, without secrets) ==="
read_access_log > "$TMP_DIR/access.jsonl"
python3 - "$TMP_DIR/access.jsonl" "$start_lines" "$EXPECTED_LOG" "$TMP_DIR/urls.txt" <<'PY'
import json, pathlib, re, sys
from datetime import datetime

lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
new_lines = lines[int(sys.argv[2]):]
expected = [tuple(l.split("\t")) for l in pathlib.Path(sys.argv[3]).read_text(encoding="utf-8").splitlines()]
fields = {"ts", "request_id", "remote_addr", "method", "action", "bucket", "key", "principal", "decision", "reason", "status"}
actual, ids = [], set()
for line in new_lines:
    row = json.loads(line)
    if set(row) != fields:
        sys.exit(f"FAIL: unexpected access log fields {sorted(row)}")
    datetime.fromisoformat(row["ts"])
    if not row["remote_addr"] or row["request_id"] in ids:
        sys.exit(f"FAIL: access log row lacks a remote address or repeats a request id: {row}")
    ids.add(row["request_id"])
    actual.append((row["method"], row["action"], row["bucket"], row["key"], row["principal"], row["decision"], row["reason"], str(row["status"])))
if len(expected) < 60:
    sys.exit(f"FAIL: internal error, only {len(expected)} expected rows were collected")
if actual != expected:
    for i in range(max(len(actual), len(expected))):
        a = actual[i] if i < len(actual) else None
        e = expected[i] if i < len(expected) else None
        if a != e:
            sys.exit(f"FAIL: access log mismatch at row {i + 1} (recorded {len(actual)}, expected {len(expected)}):\n  expected: {e}\n  recorded: {a}")
raw = "\n".join(new_lines)
signatures = re.findall(r"X-Lab-Signature=([0-9a-f]{64})", pathlib.Path(sys.argv[4]).read_text(encoding="utf-8"))
if len(signatures) != 3:
    sys.exit("FAIL: internal error, could not collect the 3 handed-out signatures")
for secret in ["labsecret", "tok_frontdesk", "X-Lab-Signature", "X-Lab-Expires", "山田 太郎", "鈴木 一郎", "RSV-DEMO", *signatures]:
    if secret in raw:
        sys.exit(f"FAIL: sensitive value '{secret[:16]}' was written to the access log")
allow = sum(1 for a in actual if a[5] == "allow")
print(f"PASS [4]: all {len(actual)} storage requests of this run matched the access log 1-to-1 in order ({allow} allowed, {len(actual) - allow} denied) with no signature, secret, token or guest name.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
