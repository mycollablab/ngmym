#!/bin/bash
# Checks ngmym on a CPU without AVX (for example a Celeron J-series), where the
# full build cannot run and the build without analytics ("lite") is used.
# Run it from the repository, as a normal user who can sudo:
#
#   test/no-avx-check.sh             build and test only; changes nothing on the system
#   test/no-avx-check.sh --install   also install ngmym-lite for real, build a proxy
#                                     host, check it through nginx, and leave it installed
#
# Remove that installation again with: sudo ngmym uninstall --purge
#
# It works on a CPU with AVX too, and says which case it is in.
set -u
cd "$(dirname "$0")/.."
export PATH="$HOME/.local/go/bin:$HOME/.local/node/bin:$HOME/.local/bin:$PATH"
fails=0
ok()   { echo "[ok  ] $*"; }
bad()  { echo "[FAIL] $*"; fails=$((fails + 1)); }
note() { echo "       $*"; }

echo "== 1. This CPU"
note "$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
if grep -qw avx /proc/cpuinfo; then
  avx=yes; note "AVX: yes (the full build runs here too)"
else
  avx=no; note "AVX: no (only the build without analytics can run)"
fi

echo "== 2. Build"
if make lite >/tmp/ngmym-lite-build.log 2>&1; then
  ok "built bin/ngmym-lite ($(du -h bin/ngmym-lite | cut -f1))"
else
  bad "make lite failed; see /tmp/ngmym-lite-build.log"; exit 1
fi
if out=$(./bin/ngmym-lite version 2>&1); then
  ok "it starts: $out"
else
  bad "bin/ngmym-lite does not start: $out"; exit 1
fi

if [ -x bin/ngmym ]; then
  ./bin/ngmym version >/dev/null 2>&1; code=$?
  if [ "$avx" = no ]; then
    if [ $code -eq 132 ]; then ok "the full build stops with \"Illegal instruction\" here, as expected without AVX"
    elif [ $code -eq 0 ]; then note "unexpected: the full build started on a CPU without AVX"
    else note "the full build exits with $code here"; fi
  elif [ $code -eq 0 ]; then
    ok "the full build starts (this CPU has AVX)"
  else
    bad "the full build exits with $code although this CPU has AVX"
  fi
else
  note "no bin/ngmym here; build it with \"make go\" to see it fail on a CPU without AVX"
fi

echo "== 3. Tests of the build without analytics (several minutes; uses a real nginx where installed)"
if CGO_ENABLED=0 go test -count=1 -tags lite ./... >/tmp/ngmym-lite-test.log 2>&1; then
  ok "all packages pass ($(grep -c '^ok' /tmp/ngmym-lite-test.log) with tests)"
else
  bad "tests failed; see /tmp/ngmym-lite-test.log"
  grep -E '^(--- FAIL|FAIL)' /tmp/ngmym-lite-test.log | head -10
fi

if [ "${1:-}" != "--install" ]; then
  echo
  if [ $fails -eq 0 ]; then echo "No problems. Run with --install to also check a real installation."; else echo "$fails problem(s)."; fi
  exit $((fails > 0))
fi

echo "== 4. A real installation"
name="${NGMYM_TEST_NAME:-$(hostname -f 2>/dev/null || hostname)}"
pass="check-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
if sudo env NGMYM_ADMIN_PASSWORD="$pass" ./bin/ngmym-lite install --yes --fqdn "$name" --admin-email admin@example.com >/tmp/ngmym-install.log 2>&1; then
  ok "ngmym-lite installed, admin interface at https://$name/"
else
  bad "the installer failed; see /tmp/ngmym-install.log"; tail -5 /tmp/ngmym-install.log; exit 1
fi
if grep -q "already exists" /tmp/ngmym-install.log; then
  note "an administrator account already existed; the API checks below are skipped (sign in yourself)"
  pass=""
fi
if sudo ngmym doctor >/tmp/ngmym-doctor.log 2>&1; then ok "ngmym doctor: no failures"; else bad "ngmym doctor reports failures"; grep FAIL /tmp/ngmym-doctor.log; fi
grep -E "CPU|analytics" /tmp/ngmym-doctor.log | sed 's/^/       /'
if systemctl is-active --quiet ngmym; then ok "the service is running: $(ngmym version)"; else bad "the ngmym service is not running"; fi

if [ -n "$pass" ]; then
  jar=$(mktemp)
  H=(-sk --resolve "$name:443:127.0.0.1" -b "$jar" -c "$jar" -H 'X-Requested-With: check' -H 'Content-Type: application/json')
  code() { curl "${H[@]}" -o /tmp/ngmym-check-body -w '%{http_code}' "$@"; }

  if [ "$(code -d "{\"email\":\"admin@example.com\",\"password\":\"$pass\"}" "https://$name/api/v1/auth/login")" = 200 ]; then
    ok "signed in through nginx over HTTPS"
  else
    bad "sign-in failed: $(cat /tmp/ngmym-check-body)"
  fi
  if [ "$(code "https://$name/api/analytics/summary")" = 404 ]; then
    ok "the analytics API says analytics are off"
  else
    bad "analytics API: $(cat /tmp/ngmym-check-body)"
  fi

  # A backend to proxy to, and a host for it.
  python3 -m http.server 19000 --bind 127.0.0.1 --directory "$(mktemp -d)" >/dev/null 2>&1 &
  backend=$!
  trap 'kill $backend 2>/dev/null' EXIT
  sleep 1
  c=$(code -d '{"domains":["no-avx-check.example.com"],"upstreams":[{"host":"127.0.0.1","port":19000}]}' "https://$name/api/v1/proxy-hosts")
  if [ "$c" = 201 ]; then ok "proxy host created and applied"; else bad "creating a proxy host: HTTP $c $(cat /tmp/ngmym-check-body)"; fi
  served=no
  for _ in $(seq 1 20); do
    if curl -s -m 5 -H 'Host: no-avx-check.example.com' http://127.0.0.1/ | grep -qi "directory listing"; then served=yes; break; fi
    sleep 0.5
  done
  if [ $served = yes ]; then ok "a request for the host reaches the backend through nginx"; else bad "the host is not served through nginx"; fi

  c=$(code -d '{"domains":["bad.example.com"],"upstreams":[{"host":"127.0.0.1","port":19000}],"advanced_config":"no_such_directive on;"}' "https://$name/api/v1/proxy-hosts")
  if [ "$c" = 422 ]; then ok "a change nginx rejects is refused and not saved"; else bad "a rejected change: HTTP $c"; fi

  if sudo grep -rq "access.sock" /etc/nginx/ngmym/live/; then bad "nginx is told to log to ngmym although analytics are off"; else ok "nginx is not told to log to ngmym"; fi
  if sudo test -e /var/lib/ngmym/analytics.duckdb; then bad "an analytics database was created"; else ok "no analytics database was created"; fi
  note "administrator: admin@example.com   password: $pass"
  rm -f "$jar"
fi

echo
if [ $fails -eq 0 ]; then
  echo "No problems. ngmym-lite is installed; remove it with: sudo ngmym uninstall --purge"
else
  echo "$fails problem(s)."
fi
exit $((fails > 0))
