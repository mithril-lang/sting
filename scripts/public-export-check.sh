#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  for forbidden in \
    'hermes/profiles/zap-scanner/skills/fleet-resource-allocation' \
    'docs/security-assessment-outreach.en.txt' \
    'docs/security-assessment-outreach.ja.txt' \
    'hermes/profiles/zap-scanner/config.yaml' \
    'hermes/profiles/zap-scanner/cron/jobs.json' \
    'hermes/profiles/zap-scanner/SOUL.md'; do
    if git cat-file -e "HEAD:$forbidden" 2>/dev/null; then
      echo "FAIL: HEAD still tracks $forbidden" >&2
      fail=1
    fi
  done
fi

if rg -n -i '/Users/junkawasaki|j@kotobalabs\.com|jun784@gmail\.com|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|aozora-d1-operator-secret|t_929a4e84e1b24defac1b01ff|security find-generic-password|api\.murakumo\.cloud|api\.kotoba\.cloud' \
  . --hidden --glob '!.git/**' --glob '!test/kotoba/zap_proxy/coverage_test.cljc' --glob '!kotoba/build/plugin.mjs' \
  --glob '!scripts/public-export-check.sh' --glob '!scripts/history-rebuild.md'; then
  echo "FAIL: internal or credential-shaped content remains in public candidate" >&2
  fail=1
fi

if find . -path './.git' -prune -o -type f \( -name '*.jar' -o -name '*.zip' -o -name '*.so' -o -name '*.dylib' -o -name '*.exe' -o -name '*.class' \) -print | grep -q .; then
  echo "FAIL: binary third-party archive or executable found" >&2
  fail=1
fi

if [ "$fail" -ne 0 ]; then exit 1; fi
echo "public export cleanliness: PASS"
