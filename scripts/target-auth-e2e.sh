#!/usr/bin/env bash
# Loopback E2E for grey-box target auth. Starts a local HTTP server that
# records only counts and header booleans, then runs the built launcher
# with fake bearer and cookie values held in environment variables.
# Asserts both headers reach the server, neither fake value appears in
# reports, scan.json, stdout, stderr, or curl argv, and a configured but
# unset variable fails closed before any network call. Loopback only.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
SCRATCH_ROOT="/Volumes/Extreme SSD/worktrees/sting-target-auth-scratch"
if [ -d "$SCRATCH_ROOT" ]; then
  BASE=$(mktemp -d "$SCRATCH_ROOT/target-auth-e2e.XXXXXX")
else
  BASE=$(mktemp -d)
fi
SRV_PID=""
cleanup() {
  if [ -n "$SRV_PID" ]; then kill "$SRV_PID" 2>/dev/null || true; wait "$SRV_PID" 2>/dev/null || true; fi
  rm -rf "$BASE"
}
trap cleanup EXIT
cat > "$BASE/srv.py" <<'PYEOF'
import http.server
import json
import sys
CAPTURE_FILE = sys.argv[1]
COUNT_FILE = sys.argv[2]
def bump():
    try:
        with open(COUNT_FILE) as fh:
            n = int(fh.read().strip() or "0")
    except Exception:
        n = 0
    with open(COUNT_FILE, "w") as fh:
        fh.write(str(n + 1))
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        bump()
        record = {
            "path": self.path.split("?")[0],
            "bearer_ok": self.headers.get("Authorization") == "Bearer test-target-bearer-value",
            "cookie_ok": self.headers.get("Cookie") == "test-target-cookie-value",
        }
        with open(CAPTURE_FILE, "a") as fh:
            fh.write(json.dumps(record) + chr(10))
        if self.path == "/":
            body = b'<html><body><a href="/">home</a></body></html>'
            self.reply(200, {"content-type": "text/html"}, body)
        else:
            self.reply(404, {"content-type": "text/plain"}, b"not found")
    def reply(self, status, headers, body):
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
print(server.server_address[1], flush=True)
server.serve_forever()
PYEOF
printf '0' > "$BASE/hits.txt"
: > "$BASE/capture.jsonl"
timeout 120 python3 "$BASE/srv.py" "$BASE/capture.jsonl" "$BASE/hits.txt" > "$BASE/port.txt" 2> "$BASE/srv.log" &
SRV_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  [ -s "$BASE/port.txt" ] && break
  sleep 0.3
done
PORT=$(head -1 "$BASE/port.txt")
if [ -z "$PORT" ]; then echo "TARGET AUTH FAIL: server did not start"; exit 1; fi
TARGET="http://127.0.0.1:$PORT/"
echo "target auth server: loopback (port redacted)"
FAIL=0
note() { echo "target-auth $1"; }
STING_RELEASE_OUT="$BASE/sting-release.tar.gz" bash scripts/build-release.sh > "$BASE/build.log" 2>&1 || { echo "TARGET AUTH FAIL: build-release failed"; exit 1; }
mkdir -p "$BASE/installed"
tar -xzf "$BASE/sting-release.tar.gz" -C "$BASE/installed"
LAUNCHER="$BASE/installed/sting"
mkdir -p "$BASE/bin"
cat > "$BASE/bin/curl" <<'SHEOF'
#!/usr/bin/env bash
printf '%s
' "$@" >> "$STING_CURL_ARGV_LOG"
exec /usr/bin/curl "$@"
SHEOF
chmod +x "$BASE/bin/curl"
seeded="appr-ta-1"
printf '{"id":"%s","target":"%s","mode":"passive","max-pages":50}
' "$seeded" "$TARGET" > "$BASE/seeded.jsonl"
mkdir -p "$BASE/case1"
env -u OPENROUTER_API_KEY -u STING_LLM_API_KEY -u STING_TARGET_AUTH_BEARER_ENV -u STING_TARGET_AUTH_COOKIE_ENV PATH="$BASE/bin:$PATH" STING_CURL_ARGV_LOG="$BASE/curl-argv1.txt" STING_APPROVALS_FILE="$BASE/seeded.jsonl" MY_TEST_BEARER="test-target-bearer-value" MY_TEST_COOKIE="test-target-cookie-value" timeout 90 "$LAUNCHER" --target "$TARGET" --yes --approval-id "$seeded" --runs-dir "$BASE/case1/runs" --no-color --target-auth-bearer-env MY_TEST_BEARER --target-auth-cookie-env MY_TEST_COOKIE > "$BASE/case1/stdout.txt" 2> "$BASE/case1/stderr.txt"
code1=$?
echo "case1 target-auth exit: $code1"
if [ "$code1" != "0" ]; then echo "FAIL case1: exit code"; FAIL=1; head -n 5 "$BASE/case1/stderr.txt"; fi
hits1=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
echo "case1 server hits: $hits1"
if python3 -c "
import json,sys
rows=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
assert rows, 'no request captured'
assert any(r.get('bearer_ok') for r in rows), 'bearer header missing or wrong'
assert any(r.get('cookie_ok') for r in rows), 'cookie header missing or wrong'
print('captured headers ok')
" "$BASE/capture.jsonl"; then note "case1 server saw both headers"; else echo "FAIL case1: headers"; FAIL=1; fi
report1=$(find "$BASE/case1/runs" -name report.json 2>/dev/null | head -1)
html1=$(find "$BASE/case1/runs" -name report.html 2>/dev/null | head -1)
scan1=$(find "$BASE/case1/runs" -name scan.json 2>/dev/null | head -1)
if [ -n "$report1" ] && [ -f "$report1" ]; then note "case1 report.json present"; else echo "FAIL case1: no report.json"; FAIL=1; fi
if [ -n "$html1" ] && [ -f "$html1" ]; then note "case1 report.html present"; else echo "FAIL case1: no report.html"; FAIL=1; fi
for surface in "$BASE/case1/stdout.txt" "$BASE/case1/stderr.txt" "$report1" "$html1" "$scan1"; do
  if [ -n "$surface" ] && [ -f "$surface" ] && grep -q -E "test-target-bearer-value|test-target-cookie-value" "$surface"; then echo "FAIL case1: fake value leaked into $(basename "$surface")"; FAIL=1; fi
done
note "case1 fake values absent from outputs checked"
if [ -f "$BASE/curl-argv1.txt" ] && grep -q -E "test-target-bearer-value|test-target-cookie-value" "$BASE/curl-argv1.txt"; then echo "FAIL case1: fake value leaked into curl argv"; FAIL=1; else note "case1 fake values absent from curl argv"; fi
HDR_LEFT=0
ls /tmp/sting-target-auth-*.hdr >/dev/null 2>&1 && HDR_LEFT=1
if [ -n "$TMPDIR" ]; then ls "$TMPDIR"/sting-target-auth-*.hdr >/dev/null 2>&1 && HDR_LEFT=1; fi
ls "$BASE"/sting-target-auth-*.hdr >/dev/null 2>&1 && HDR_LEFT=1
if [ "$HDR_LEFT" = "1" ]; then echo "FAIL case1: header temp file remains"; FAIL=1; else note "case1 header temp file removed"; fi
hits_before2=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
mkdir -p "$BASE/case2"
env -u OPENROUTER_API_KEY -u STING_LLM_API_KEY -u STING_TARGET_AUTH_BEARER_ENV -u STING_TARGET_AUTH_COOKIE_ENV -u MY_TEST_BEARER -u MY_TEST_COOKIE PATH="$BASE/bin:$PATH" STING_CURL_ARGV_LOG="$BASE/curl-argv2.txt" STING_APPROVALS_FILE="$BASE/seeded.jsonl" timeout 90 "$LAUNCHER" --target "$TARGET" --yes --approval-id "$seeded" --runs-dir "$BASE/case2/runs" --no-color --target-auth-bearer-env MY_TEST_BEARER > "$BASE/case2/stdout.txt" 2> "$BASE/case2/stderr.txt"
code2=$?
echo "case2 unset-value exit: $code2"
hits_after2=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
echo "case2 server hits before=$hits_before2 after=$hits_after2"
if [ "$hits_after2" = "$hits_before2" ]; then note "case2 zero server GETs"; else echo "FAIL case2: server request made without value"; FAIL=1; fi
if [ "$code2" != "0" ]; then note "case2 nonzero exit"; else echo "FAIL case2: expected fail-closed exit"; FAIL=1; fi
if grep -q "target-auth-missing" "$BASE/case2/stdout.txt" "$BASE/case2/stderr.txt" 2>/dev/null; then note "case2 target-auth-missing reported"; else echo "FAIL case2: no target-auth-missing"; head -n 5 "$BASE/case2/stdout.txt" "$BASE/case2/stderr.txt"; FAIL=1; fi
mkdir -p "$BASE/bin3"
cat > "$BASE/bin3/curl" <<'SHEOF'
#!/usr/bin/env bash
printf 'call
' >> "$STING_CURL_COUNT_LOG"
exit 7
SHEOF
chmod +x "$BASE/bin3/curl"
run_shim_probe() {
  probe_label="$1"
  probe_target="$2"
  probe_dir="$3"
  mkdir -p "$probe_dir"
  printf '{"id":"appr-ta-shim","target":"%s","mode":"passive","max-pages":50}
' "$probe_target" > "$probe_dir/seeded.jsonl"
  : > "$probe_dir/curl-calls.txt"
  env -u OPENROUTER_API_KEY -u STING_LLM_API_KEY -u STING_TARGET_AUTH_BEARER_ENV -u STING_TARGET_AUTH_COOKIE_ENV PATH="$BASE/bin3:$PATH" STING_CURL_COUNT_LOG="$probe_dir/curl-calls.txt" STING_APPROVALS_FILE="$probe_dir/seeded.jsonl" MY_TEST_BEARER="test-target-bearer-value" MY_TEST_COOKIE="test-target-cookie-value" timeout 60 "$LAUNCHER" --target "$probe_target" --yes --approval-id appr-ta-shim --runs-dir "$probe_dir/runs" --no-color --target-auth-bearer-env MY_TEST_BEARER --target-auth-cookie-env MY_TEST_COOKIE > "$probe_dir/stdout.txt" 2> "$probe_dir/stderr.txt"
  probe_code=$?
  probe_calls=$(wc -l < "$probe_dir/curl-calls.txt" | tr -d ' ')
  echo "$probe_label exit: $probe_code curl-calls: $probe_calls"
  if [ "$probe_code" != "0" ]; then :; else echo "FAIL $probe_label: expected nonzero exit"; FAIL=1; fi
  if [ "$probe_calls" = "0" ]; then note "$probe_label zero curl invocations"; else echo "FAIL $probe_label: curl invoked"; FAIL=1; fi
  if grep -q "target-auth-invalid" "$probe_dir/stdout.txt" "$probe_dir/stderr.txt" 2>/dev/null; then note "$probe_label target-auth-invalid reported"; else echo "FAIL $probe_label: no target-auth-invalid"; head -n 5 "$probe_dir/stdout.txt" "$probe_dir/stderr.txt"; FAIL=1; fi
  if grep -q -E "test-target-bearer-value|test-target-cookie-value" "$probe_dir/stdout.txt" "$probe_dir/stderr.txt" 2>/dev/null; then echo "FAIL $probe_label: fake value in output"; FAIL=1; else note "$probe_label fake values absent from output"; fi
}
run_shim_probe "case3 uppercase" "HTTP://app.example.test:8080/" "$BASE/case3"
run_shim_probe "case4 userinfo" "http://localhost:@app.example.test:8080/" "$BASE/case4"

if [ "$FAIL" -ne 0 ]; then echo "TARGET AUTH FAIL"; exit 1; fi
echo "TARGET AUTH PASS"
