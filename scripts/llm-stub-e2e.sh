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
  if [ -n "$SRV_PID" ]; then kill "$SRV_PID" 2>/dev/null; fi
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

if [ "$FAIL" -ne 0 ]; then echo "LLM STUB FAIL"; exit 1; fi
echo "LLM STUB PASS"
