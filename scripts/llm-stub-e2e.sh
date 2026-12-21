#!/usr/bin/env bash
# Loopback stub E2E for the BYOK LLM summary. Starts a local HTTP server that
# serves the scan target and captures /chat/completions requests, then runs
# the built launcher with a fake key. Asserts OpenRouter attribution headers
# are present, the fake key never appears in outputs or curl argv, and an
# unset key fails closed before any LLM request. Real provider calls never run.
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
BASE=$(mktemp -d)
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
        if self.path == "/":
            body = b'<html><body><a href="/">home</a></body></html>'
            self.reply(200, {"content-type": "text/html"}, body)
        else:
            self.reply(404, {"content-type": "text/plain"}, b"not found")

    def do_POST(self):
        if self.path.startswith("/v1/chat/completions"):
            length = int(self.headers.get("content-length") or "0")
            body = self.rfile.read(length) if length > 0 else b""
            record = {
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body.decode("utf-8", "replace"),
            }
            with open(CAPTURE_FILE, "a") as fh:
                fh.write(json.dumps(record) + "\n")
            bump()
            req = json.loads(body.decode("utf-8", "replace") or "{}")
            if req.get("model") == "err/model":
                payload = b'{"error":{"message":"STUB400MARKER sk-test-fake fragment"}}'
                self.reply(400, {"content-type": "application/json"}, payload)
                return
            payload = b'{"choices":[{"message":{"role":"assistant","content":"stub summary"}}]}'
            self.reply(200, {"content-type": "application/json"}, payload)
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
python3 "$BASE/srv.py" "$BASE/capture.jsonl" "$BASE/hits.txt" > "$BASE/port.txt" 2> "$BASE/srv.log" &
SRV_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  [ -s "$BASE/port.txt" ] && break
  sleep 0.3
done
PORT=$(head -1 "$BASE/port.txt")
if [ -z "$PORT" ]; then echo "LLM STUB FAIL: server did not start"; exit 1; fi
TARGET="http://127.0.0.1:$PORT/"
LLM_BASE="http://127.0.0.1:$PORT/v1"
echo "llm stub server: loopback (port redacted)"

FAIL=0
note() { echo "llm-stub $1"; }

STING_RELEASE_OUT="$BASE/sting-release.tar.gz" bash scripts/build-release.sh > "$BASE/build.log" 2>&1 || { echo "LLM STUB FAIL: build-release failed"; exit 1; }
mkdir -p "$BASE/installed"
tar -xzf "$BASE/sting-release.tar.gz" -C "$BASE/installed"
LAUNCHER="$BASE/installed/sting"

mkdir -p "$BASE/bin"
cat > "$BASE/bin/curl" <<'SHEOF'
#!/usr/bin/env bash
printf '%s\n' "$@" >> "$STING_CURL_ARGV_LOG"
exec /usr/bin/curl "$@"
SHEOF
chmod +x "$BASE/bin/curl"

seeded="appr-llm-1"
printf '{"id":"%s","target":"%s","mode":"passive","max-pages":50}\n' "$seeded" "$TARGET" > "$BASE/seeded.jsonl"
mkdir -p "$BASE/case1"
env -u OPENROUTER_API_KEY PATH="$BASE/bin:$PATH" STING_CURL_ARGV_LOG="$BASE/curl-argv.txt" STING_APPROVALS_FILE="$BASE/seeded.jsonl" STING_LLM_API_KEY="sk-test-fake" "$LAUNCHER" --target "$TARGET" --yes --approval-id "$seeded" --runs-dir "$BASE/case1/runs" --llm-provider openrouter --llm-model test/model --llm-base-url "$LLM_BASE" > "$BASE/case1/stdout.txt" 2> "$BASE/case1/stderr.txt"
code1=$?
echo "case1 llm exit: $code1"
if [ "$code1" != "0" ]; then echo "FAIL case1: exit code"; FAIL=1; cat "$BASE/case1/stderr.txt"; fi
if python3 -c "
import json,sys
rows=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
assert rows, 'no llm request captured'
h=rows[0]['headers']
assert h.get('http-referer')=='https://mithril.fund', h.get('http-referer')
assert h.get('x-openrouter-title')=='Mithril Agent - Sting', h.get('x-openrouter-title')
assert h.get('x-openrouter-categories')=='cli-agent,security', h.get('x-openrouter-categories')
assert 'x-openrouter-app-visibility' not in h, 'visibility header sent by default'
assert h.get('authorization','').startswith('Bearer '), 'missing bearer auth'
body=json.loads(rows[0]['body'])
assert body.get('model')=='test/model', body.get('model')
assert isinstance(body.get('messages'), list) and body['messages'], 'no messages'
print('captured headers ok')
" "$BASE/capture.jsonl"; then note "case1 attribution headers present"; else echo "FAIL case1: headers"; FAIL=1; fi
report1=$(find "$BASE/case1/runs" -name report.json 2>/dev/null | head -1)
scan1=$(find "$BASE/case1/runs" -name scan.json 2>/dev/null | head -1)
if [ -n "$report1" ] && [ -f "$report1" ]; then note "case1 report.json present"; else echo "FAIL case1: no report.json"; FAIL=1; fi
for surface in "$BASE/case1/stdout.txt" "$BASE/case1/stderr.txt" "$report1" "$scan1"; do
  if [ -n "$surface" ] && [ -f "$surface" ] && grep -q "sk-test-fake" "$surface"; then echo "FAIL case1: fake key leaked into $(basename "$surface")"; FAIL=1; fi
done
note "case1 fake key absent from outputs checked"
if [ -f "$BASE/curl-argv.txt" ] && grep -q "sk-test-fake" "$BASE/curl-argv.txt"; then echo "FAIL case1: fake key leaked into curl argv"; FAIL=1; else note "case1 fake key absent from curl argv"; fi
if ls "$BASE"/sting-llm-*.hdr >/dev/null 2>&1 || ls "${TMPDIR:-/tmp}"/sting-llm-*.hdr >/dev/null 2>&1; then echo "FAIL case1: header temp file remains"; FAIL=1; else note "case1 header temp file removed"; fi

hits_before=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
mkdir -p "$BASE/case2"
env -u OPENROUTER_API_KEY -u STING_LLM_API_KEY PATH="$BASE/bin:$PATH" STING_CURL_ARGV_LOG="$BASE/curl-argv2.txt" STING_APPROVALS_FILE="$BASE/seeded.jsonl" "$LAUNCHER" --target "$TARGET" --yes --approval-id "$seeded" --runs-dir "$BASE/case2/runs" --llm-provider openrouter --llm-model test/model --llm-base-url "$LLM_BASE" > "$BASE/case2/stdout.txt" 2> "$BASE/case2/stderr.txt"
code2=$?
echo "case2 missing-key exit: $code2"
hits_after=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
echo "case2 llm hits before=$hits_before after=$hits_after"
if [ "$hits_after" = "$hits_before" ]; then note "case2 no llm request made"; else echo "FAIL case2: llm request made without key"; FAIL=1; fi
if [ "$code2" != "0" ]; then note "case2 nonzero exit"; else echo "FAIL case2: expected fail-closed exit"; FAIL=1; fi
if grep -q "llm-key-missing" "$BASE/case2/stdout.txt" "$BASE/case2/stderr.txt" 2>/dev/null; then note "case2 llm-key-missing reported"; else echo "FAIL case2: no llm-key-missing"; cat "$BASE/case2/stdout.txt" "$BASE/case2/stderr.txt"; FAIL=1; fi

# case3: custom key env name (--llm-api-key-env space form) with loopback base.
hits_before3=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
mkdir -p "$BASE/case3"
env -u OPENROUTER_API_KEY -u STING_LLM_API_KEY PATH="$BASE/bin:$PATH" STING_CURL_ARGV_LOG="$BASE/curl-argv3.txt" STING_APPROVALS_FILE="$BASE/seeded.jsonl" STING_CUSTOM_LLM_KEY="sk-test-fake" "$LAUNCHER" --target "$TARGET" --yes --approval-id "$seeded" --runs-dir "$BASE/case3/runs" --llm-provider custom --llm-model test/model --llm-base-url "$LLM_BASE" --llm-api-key-env STING_CUSTOM_LLM_KEY > "$BASE/case3/stdout.txt" 2> "$BASE/case3/stderr.txt"
code3=$?
echo "case3 custom-key-env exit: $code3"
hits_after3=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
if [ "$code3" = "0" ]; then note "case3 custom key env resolves"; else echo "FAIL case3: exit code"; FAIL=1; cat "$BASE/case3/stderr.txt"; fi
if [ "$hits_after3" != "$hits_before3" ]; then note "case3 llm request made with custom key env"; else echo "FAIL case3: no llm request with custom key env"; FAIL=1; fi
report3=$(find "$BASE/case3/runs" -name report.json 2>/dev/null | head -1)
html3=$(find "$BASE/case3/runs" -name report.html 2>/dev/null | head -1)
if [ -n "$report3" ] && grep -q "stub summary" "$report3"; then note "case3 summary preserved in report.json"; else echo "FAIL case3: stub summary missing from report.json"; FAIL=1; fi
if [ -n "$html3" ] && grep -q "stub summary" "$html3"; then note "case3 summary preserved in report.html"; else echo "FAIL case3: stub summary missing from report.html"; FAIL=1; fi
if grep -q "stub summary" "$BASE/case3/stdout.txt"; then note "case3 summary preserved in stdout"; else echo "FAIL case3: stub summary missing from stdout"; FAIL=1; fi
for surface in "$BASE/case3/stdout.txt" "$BASE/case3/stderr.txt" "$report3" "$html3"; do
  if [ -n "$surface" ] && [ -f "$surface" ] && grep -q "sk-test-fake" "$surface"; then echo "FAIL case3: fake key leaked into $(basename "$surface")"; FAIL=1; fi
done
if [ -f "$BASE/curl-argv3.txt" ] && grep -q "sk-test-fake" "$BASE/curl-argv3.txt"; then echo "FAIL case3: fake key leaked into curl argv"; FAIL=1; else note "case3 fake key absent from curl argv"; fi
if python3 -c "
import json,sys
rows=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
assert len(rows)>=2, 'expected at least 2 captured llm requests'
h=rows[-1]['headers']
for k in ('http-referer','x-openrouter-title','x-openrouter-categories','x-openrouter-app-visibility'):
    assert k not in h, 'unexpected attribution header for custom: '+k
assert h.get('authorization','').startswith('Bearer '), 'missing bearer auth (custom)'
print('captured headers ok (custom)')
" "$BASE/capture.jsonl"; then note "case3 no attribution headers for custom"; else echo "FAIL case3: custom headers"; FAIL=1; fi

# case4: openai provider sends no attribution headers (loopback base only, N6).
hits_before4=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
mkdir -p "$BASE/case4"
env -u OPENROUTER_API_KEY PATH="$BASE/bin:$PATH" STING_CURL_ARGV_LOG="$BASE/curl-argv4.txt" STING_APPROVALS_FILE="$BASE/seeded.jsonl" STING_LLM_API_KEY="sk-test-fake" "$LAUNCHER" --target "$TARGET" --yes --approval-id "$seeded" --runs-dir "$BASE/case4/runs" --llm-provider openai --llm-model test/model --llm-base-url "$LLM_BASE" > "$BASE/case4/stdout.txt" 2> "$BASE/case4/stderr.txt"
code4=$?
echo "case4 openai exit: $code4"
hits_after4=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
if [ "$code4" = "0" ] && [ "$hits_after4" != "$hits_before4" ]; then note "case4 llm request made for openai"; else echo "FAIL case4: exit/hits"; FAIL=1; cat "$BASE/case4/stderr.txt"; fi
if python3 -c "
import json,sys
rows=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
assert rows, 'no llm request captured'
h=rows[-1]['headers']
for k in ('http-referer','x-openrouter-title','x-openrouter-categories','x-openrouter-app-visibility'):
    assert k not in h, 'unexpected attribution header for openai: '+k
assert h.get('authorization','').startswith('Bearer '), 'missing bearer auth (openai)'
print('captured headers ok (openai)')
" "$BASE/capture.jsonl"; then note "case4 no attribution headers for openai"; else echo "FAIL case4: openai headers"; FAIL=1; fi
report4=$(find "$BASE/case4/runs" -name report.json 2>/dev/null | head -1)
if [ -n "$report4" ] && grep -q "stub summary" "$report4"; then note "case4 summary preserved in report.json"; else echo "FAIL case4: stub summary missing"; FAIL=1; fi
for surface in "$BASE/case4/stdout.txt" "$BASE/case4/stderr.txt" "$report4"; do
  if [ -n "$surface" ] && [ -f "$surface" ] && grep -q "sk-test-fake" "$surface"; then echo "FAIL case4: fake key leaked into $(basename "$surface")"; FAIL=1; fi
done
if [ -f "$BASE/curl-argv4.txt" ] && grep -q "sk-test-fake" "$BASE/curl-argv4.txt"; then echo "FAIL case4: fake key leaked into curl argv"; FAIL=1; else note "case4 fake key absent from curl argv"; fi

# case5: missing key makes zero network calls, scan GETs included (loopback base only, N6).
mkdir -p "$BASE/case5"
cp "$BASE/hits.txt" "$BASE/hits-before5.txt" 2>/dev/null || printf '0' > "$BASE/hits-before5.txt"
env -u OPENROUTER_API_KEY -u STING_LLM_API_KEY -u STING_CUSTOM_LLM_KEY PATH="$BASE/bin:$PATH" STING_CURL_ARGV_LOG="$BASE/curl-argv5.txt" STING_APPROVALS_FILE="$BASE/seeded.jsonl" "$LAUNCHER" --target "$TARGET" --yes --approval-id "$seeded" --runs-dir "$BASE/case5/runs" --llm-provider openrouter --llm-model test/model --llm-base-url "$LLM_BASE" > "$BASE/case5/stdout.txt" 2> "$BASE/case5/stderr.txt"
code5=$?
echo "case5 missing-key-zero-calls exit: $code5"
hits_after5=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
hits_before5=$(cat "$BASE/hits-before5.txt")
if [ "$hits_after5" = "$hits_before5" ]; then note "case5 zero network calls without key (no GET, no POST)"; else echo "FAIL case5: network call made without key (before=$hits_before5 after=$hits_after5)"; FAIL=1; fi
if [ "$code5" != "0" ]; then note "case5 nonzero exit"; else echo "FAIL case5: expected fail-closed exit"; FAIL=1; fi
if grep -q "llm-key-missing" "$BASE/case5/stdout.txt" "$BASE/case5/stderr.txt" 2>/dev/null; then note "case5 llm-key-missing reported"; else echo "FAIL case5: no llm-key-missing"; cat "$BASE/case5/stdout.txt" "$BASE/case5/stderr.txt"; FAIL=1; fi

# case1 summary preservation (N1): stub summary must reach report.json and stdout.
if [ -n "$report1" ] && grep -q "stub summary" "$report1"; then note "case1 summary preserved in report.json"; else echo "FAIL case1: stub summary missing from report.json"; FAIL=1; fi
if grep -q "stub summary" "$BASE/case1/stdout.txt"; then note "case1 summary preserved in stdout"; else echo "FAIL case1: stub summary missing from stdout"; FAIL=1; fi

# case6: provider HTTP 400 records a status-only llm/error and no summary (loopback base only).
hits_before6=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
mkdir -p "$BASE/case6"
env -u OPENROUTER_API_KEY PATH="$BASE/bin:$PATH" STING_CURL_ARGV_LOG="$BASE/curl-argv6.txt" STING_APPROVALS_FILE="$BASE/seeded.jsonl" STING_LLM_API_KEY="sk-test-fake" "$LAUNCHER" --target "$TARGET" --yes --approval-id "$seeded" --runs-dir "$BASE/case6/runs" --llm-provider custom --llm-model err/model --llm-base-url "$LLM_BASE" > "$BASE/case6/stdout.txt" 2> "$BASE/case6/stderr.txt"
code6=$?
echo "case6 provider-400 exit: $code6"
hits_after6=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
if [ "$code6" = "0" ] && [ "$hits_after6" != "$hits_before6" ]; then note "case6 scan completes and llm request made"; else echo "FAIL case6: exit/hits"; FAIL=1; cat "$BASE/case6/stderr.txt"; fi
report6=$(find "$BASE/case6/runs" -name report.json 2>/dev/null | head -1)
html6=$(find "$BASE/case6/runs" -name report.html 2>/dev/null | head -1)
if [ -n "$report6" ] && [ -f "$report6" ]; then note "case6 report.json present"; else echo "FAIL case6: no report.json"; FAIL=1; fi
if [ -n "$html6" ] && [ -f "$html6" ]; then note "case6 report.html present"; else echo "FAIL case6: no report.html"; FAIL=1; fi
if python3 -c "
import json,sys
d=json.load(open(sys.argv[1]))
assert not d.get('llm_summary'), 'llm_summary present on provider 400'
print('llm_summary empty on provider 400')
" "$report6"; then note "case6 llm_summary empty"; else echo "FAIL case6: llm_summary"; FAIL=1; fi
if grep -q "provider HTTP 400 (body omitted)" "$BASE/case6/stdout.txt"; then note "case6 status-only llm error in stdout"; else echo "FAIL case6: safe llm error missing from stdout"; FAIL=1; fi
for surface in "$BASE/case6/stdout.txt" "$BASE/case6/stderr.txt" "$report6" "$html6"; do
  if [ -n "$surface" ] && [ -f "$surface" ] && grep -q -E "sk-test-fake|STUB400MARKER|fragment" "$surface"; then echo "FAIL case6: provider error leaked into $(basename "$surface")"; FAIL=1; fi
done
note "case6 fake key and error marker absent from outputs checked"
if [ -f "$BASE/curl-argv6.txt" ] && grep -q -E "sk-test-fake|STUB400MARKER" "$BASE/curl-argv6.txt"; then echo "FAIL case6: leak into curl argv"; FAIL=1; else note "case6 fake key absent from curl argv"; fi

if [ "$FAIL" -ne 0 ]; then echo "LLM STUB FAIL"; exit 1; fi
echo "LLM STUB PASS"
