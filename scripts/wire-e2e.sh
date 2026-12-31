#!/usr/bin/env bash
# Loopback wire E2E for the shipped transport. Starts a real HTTP server on
# 127.0.0.1, runs the built launcher against it through the wizard, the
# approval ledger, and the unauthorized path, then checks the viewer.
# Prints evidence lines only. Run from the repo root after build-release.sh.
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
import sys

COUNT_FILE = sys.argv[1] if len(sys.argv) > 1 else ""
PATHS_FILE = sys.argv[2] if len(sys.argv) > 2 else ""

def bump():
    if not COUNT_FILE:
        return
    try:
        with open(COUNT_FILE) as fh:
            n = int(fh.read().strip() or "0")
    except Exception:
        n = 0
    with open(COUNT_FILE, "w") as fh:
        fh.write(str(n + 1))


def record_path(path):
    if not PATHS_FILE:
        return
    try:
        with open(PATHS_FILE, "a") as fh:
            fh.write(path + "\n")
    except Exception:
        pass

CLEAN = {
    "content-type": "text/html; charset=utf-8",
    "content-security-policy": "default-src 'self'",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "geolocation=()",
    "x-frame-options": "DENY",
}

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        bump()
        record_path(self.path)
        if self.path == "/":
            body = b'<html><body><a href="/vuln">v</a><form action="/echo"><input name="q"></form></body></html>'
            self.reply(200, CLEAN, body)
        elif self.path == "/vuln":
            headers = dict(CLEAN)
            headers["set-cookie"] = "sid=1"
            headers["access-control-allow-origin"] = "*"
            headers["access-control-allow-credentials"] = "true"
            body = b'<html><head><title>Seeded vuln fixture</title></head><!--# sourceMappingURL=app.js.map --><body>hi</body></html>'
            self.reply(200, headers, body)
        elif self.path == "/echo":
            body = b"SQL syntax error: You have an error in your SQL syntax"
            self.reply(200, {"content-type": "text/html"}, body)
        elif self.path == "/app/":
            body = b'<html><body><a href="/app/next">n</a><a href="/other">o</a><a href="/">r</a></body></html>'
            self.reply(200, CLEAN, body)
        elif self.path == "/app/next":
            body = b'<html><body>next</body></html>'
            self.reply(200, CLEAN, body)
        elif self.path == "/other":
            body = b'<html><body>outside path fixture</body></html>'
            self.reply(200, CLEAN, body)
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
        sys.stderr.write("%s - %s\n" % (self.address_string(), args[0] % args[1:]))
        sys.stderr.flush()

server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
print(server.server_address[1], flush=True)
server.serve_forever()
PYEOF

printf '0' > "$BASE/hits.txt"
printf '' > "$BASE/paths.txt"
python3 "$BASE/srv.py" "$BASE/hits.txt" "$BASE/paths.txt" > "$BASE/port.txt" 2> "$BASE/srv.log" &
SRV_PID=$!
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  [ -s "$BASE/port.txt" ] && break
  sleep 0.3
done
PORT=$(head -1 "$BASE/port.txt")
if [ -z "$PORT" ]; then echo "E2E FAIL: server did not start"; exit 1; fi
TARGET="http://127.0.0.1:$PORT/"
echo "e2e server: loopback (port redacted)"

FAIL=0
note() { echo "e2e $1"; }

# Build the release artifact into scratch and unpack it.
STING_RELEASE_OUT="$BASE/sting-release.tar.gz" bash scripts/build-release.sh > "$BASE/build.log" 2>&1 || { echo "E2E FAIL: build-release failed"; exit 1; }
mkdir -p "$BASE/installed"
tar -xzf "$BASE/sting-release.tar.gz" -C "$BASE/installed"
LAUNCHER="$BASE/installed/sting"

# Case 1: wizard flow over real wire HTTP.
mkdir -p "$BASE/case1"
printf 'yes\n\n\n' | STING_APPROVALS_FILE="$BASE/case1/approvals.jsonl" "$LAUNCHER" --target "$TARGET" --runs-dir "$BASE/case1/runs" > "$BASE/case1/stdout.txt" 2> "$BASE/case1/stderr.txt"
code1=$?
echo "case1 wizard exit: $code1"
runs1=$(find "$BASE/case1/runs" -mindepth 1 -maxdepth 1 -type d | head -1)
if [ -z "$runs1" ]; then echo "FAIL case1: no run dir"; FAIL=1; else
  for f in report.json report.html scan.json; do
    if [ -f "$runs1/$f" ]; then note "case1 file present: $f"; else echo "FAIL case1: missing $f"; FAIL=1; fi
  done
  rules=$(python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(','.join(sorted({str(f.get('rule_id')) for f in d.get('findings', [])}))); print('product=' + str(d.get('product'))); print('total=' + str(d.get('total')))" "$runs1/report.json")
  echo "case1 report: $rules"
  echo "case1 run-id: $(basename "$runs1")"
fi

# Case 2: --yes with a pre-seeded ledger file.
seeded="appr-seeded-1"
printf '{"id":"%s","target":"%s","mode":"passive","max-pages":50}\n' "$seeded" "$TARGET" > "$BASE/seeded.jsonl"
mkdir -p "$BASE/case2"
STING_APPROVALS_FILE="$BASE/seeded.jsonl" "$LAUNCHER" --target "$TARGET" --yes --approval-id "$seeded" --runs-dir "$BASE/case2/runs" > "$BASE/case2/stdout.txt" 2> "$BASE/case2/stderr.txt"
code2=$?
echo "case2 seeded-ledger exit: $code2"
report2=$(find "$BASE/case2/runs" -name report.json 2>/dev/null | head -1)
if [ -n "$report2" ] && [ -f "$report2" ]; then note "case2 report.json present"; else echo "FAIL case2: no report.json"; FAIL=1; fi
if [ -n "$report2" ] && [ -f "$report2" ]; then
  if python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d.get('product')=='sting', d.get('product'); assert len(d.get('findings') or [])>=1, 'no findings'; print('product=' + str(d.get('product')) + ' findings=' + str(len(d.get('findings') or [])))" "$report2"; then note "case2 report product sting with findings"; else echo "FAIL case2: report product/findings assert"; FAIL=1; fi
fi

# Case 3: --yes without approval-id returns authorization-required, no scan.
hits_before=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
mkdir -p "$BASE/case3"
STING_APPROVALS_FILE="$BASE/case3/approvals.jsonl" "$LAUNCHER" --target "$TARGET" --yes --runs-dir "$BASE/case3/runs" > "$BASE/case3/stdout.txt" 2> "$BASE/case3/stderr.txt"
code3=$?
echo "case3 unauthorized exit: $code3"
hits_after=$(cat "$BASE/hits.txt" 2>/dev/null || echo 0)
echo "case3 server hits before=$hits_before after=$hits_after delta=$((hits_after - hits_before))"
if [ "$hits_after" = "$hits_before" ]; then note "case3 zero network hits"; else echo "FAIL case3: expected zero network hits, delta=$((hits_after - hits_before))"; FAIL=1; fi
if grep -q "authorization-required" "$BASE/case3/stderr.txt"; then note "case3 authorization-required on stderr"; else echo "FAIL case3: no authorization-required"; cat "$BASE/case3/stderr.txt"; FAIL=1; fi
if [ -e "$BASE/case3/runs" ] && find "$BASE/case3/runs" -name report.json | grep -q .; then echo "FAIL case3: report written"; FAIL=1; else note "case3 no report written"; fi

# Case 3b: batch runs use the config file, survive a malformed target, and
# match an approval for a target on the scheme's default port.
mkdir -p "$BASE/case3b"
{
  printf '{"id":"cap10","target":"%s","mode":"passive","max-pages":10}\n' "$TARGET"
  printf '{"id":"cap10-app","target":"%sapp/","mode":"passive","max-pages":10}\n' "$TARGET"
  printf '{"id":"default-port","target":"https://127.0.0.1/","mode":"passive","max-pages":50}\n'
} > "$BASE/case3b/ledger.jsonl"
printf 'max-pages = 10\n' > "$BASE/case3b/config"
batch_check() { # name, expected exit, python assertion over the summary targets, launcher args
  local name=$1 want=$2 assertion=$3; shift 3
  STING_APPROVALS_FILE="$BASE/case3b/ledger.jsonl" "$LAUNCHER" "$@" --yes --runs-dir "$BASE/case3b/$name" > "$BASE/case3b/$name.out" 2> "$BASE/case3b/$name.err"
  local code=$?
  if [ "$code" = "$want" ] && python3 -c "import json,sys; s=[t['status'] for t in json.load(open(sys.argv[1]))['targets']]; assert $assertion, s" "$BASE/case3b/$name/batch-summary.json"; then note "case3b $name"; else echo "FAIL case3b $name: exit $code"; cat "$BASE/case3b/$name.err"; FAIL=1; fi
}
batch_check config-cap 0 "s==['ok','ok']" --target "$TARGET" --target "${TARGET}app/" --approval-id cap10 --approval-id cap10-app --config "$BASE/case3b/config"
batch_check flag-default-cap 1 "s==['authorization-required']*2" --target "$TARGET" --target "${TARGET}app/" --approval-id cap10 --approval-id cap10-app
batch_check malformed-last 1 "s[0]=='ok' and s[1]!='ok'" --target "$TARGET" --target "127.0.0.1:$PORT/" --approval-id cap10 --max-pages 10
STING_APPROVALS_FILE="$BASE/case3b/ledger.jsonl" "$LAUNCHER" --target "https://127.0.0.1/" --yes --approval-id default-port --runs-dir "$BASE/case3b/port" > /dev/null 2> "$BASE/case3b/port.err"
port_report=$(find "$BASE/case3b/port" -name report.json 2>/dev/null | head -1)
if [ -n "$port_report" ] && python3 -c "import json,sys; c=json.load(open(sys.argv[1]))['coverage']; assert c['attempted_pages']==1, c" "$port_report"; then note "case3b default port approval matches"; else echo "FAIL case3b default port"; FAIL=1; fi

# Case 4: viewer lists the case1 run.
mkdir -p "$BASE/case4"
STING_APPROVALS_FILE="$BASE/case4/approvals.jsonl" "$LAUNCHER" --serve --runs-dir "$BASE/case1/runs" > "$BASE/case4/viewer.log" 2>&1 &
VIEWER_PID=$!
sleep 1.5
VIEWER_PORT=$(python3 -c "import re,sys; t=open(sys.argv[1]).read(); m=re.search(r'127\.0\.0\.1:(\d+)', t); print(m.group(1) if m else '')" "$BASE/case4/viewer.log")
if [ -z "$VIEWER_PORT" ]; then echo "FAIL case4: viewer port not found"; FAIL=1; else
  listing=$(curl -s --max-time 5 "http://127.0.0.1:$VIEWER_PORT/")
  runid=$(basename "$runs1")
  case "$listing" in *"$runid"*) note "case4 viewer lists run" ;; *) echo "FAIL case4: run not listed"; FAIL=1 ;; esac
  detail_status=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:$VIEWER_PORT/runs/$runid")
  echo "case4 viewer run detail status: $detail_status"
  if [ "$detail_status" != "200" ]; then echo "FAIL case4: detail status"; FAIL=1; fi
fi
kill "$VIEWER_PID" 2>/dev/null
wait "$VIEWER_PID" 2>/dev/null

# Case 5: path-target spider skips out-of-path candidates without fetching them.
count_path() { grep -c -x "$1" "$BASE/paths.txt" 2>/dev/null || true; }
other_before=$(count_path "/other")
root_before=$(count_path "/")
next_before=$(count_path "/app/next")
app_before=$(count_path "/app/")
seeded_path="appr-path-1"
printf '{"id":"%s","target":"%s","mode":"passive","max-pages":50}\n' "$seeded_path" "http://127.0.0.1:$PORT/app/" > "$BASE/seeded-path.jsonl"
mkdir -p "$BASE/case5"
STING_APPROVALS_FILE="$BASE/seeded-path.jsonl" "$LAUNCHER" --target "http://127.0.0.1:$PORT/app/" --yes --approval-id "$seeded_path" --runs-dir "$BASE/case5/runs" > "$BASE/case5/stdout.txt" 2> "$BASE/case5/stderr.txt"
code5=$?
echo "case5 path-target exit: $code5"
other_after=$(count_path "/other")
root_after=$(count_path "/")
next_after=$(count_path "/app/next")
app_after=$(count_path "/app/")
echo "case5 path hits: app=$app_before->$app_after next=$next_before->$next_after other=$other_before->$other_after root=$root_before->$root_after"
if [ "$code5" != "0" ]; then echo "FAIL case5: exit code"; FAIL=1; cat "$BASE/case5/stderr.txt"; fi
runs5=$(find "$BASE/case5/runs" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | head -1)
if [ -z "$runs5" ]; then echo "FAIL case5: no run dir"; FAIL=1; else
  for f in report.json report.html scan.json; do
    if [ -f "$runs5/$f" ]; then note "case5 file present: $f"; else echo "FAIL case5: missing $f"; FAIL=1; fi
  done
fi
if [ "$app_after" -gt "$app_before" ]; then note "case5 seed path fetched"; else echo "FAIL case5: seed not fetched"; FAIL=1; fi
if [ "$next_after" -gt "$next_before" ]; then note "case5 in-path link fetched"; else echo "FAIL case5: in-path link not fetched"; FAIL=1; fi
if [ "$other_after" = "$other_before" ]; then note "case5 out-of-path link not fetched"; else echo "FAIL case5: out-of-path link fetched"; FAIL=1; fi
if [ "$root_after" = "$root_before" ]; then note "case5 root link not fetched"; else echo "FAIL case5: root link fetched"; FAIL=1; fi

if [ "$FAIL" -ne 0 ]; then echo "E2E RESULT: FAIL"; exit 1; fi
echo "E2E RESULT: PASS"
