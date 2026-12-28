#!/bin/bash
# Fills a scratch instance with the sample data the project site's captures
# show, then sends sample traffic. Nothing here is real.
#
#   site-demo.sh <dir> <index>    a fresh instance (scratch-instance.sh) in <dir>
#
# Prints the administrator's password on the last line (for site-screenshots.cjs).
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
dir="$1"; i="$2"
bash "$here/scratch-instance.sh" start "$dir" "$i" >/dev/null
dir="$(cd "$dir" && pwd)"
A="http://127.0.0.1:$((28081 + 100 * i))"
J="$dir/demo.jar"; H='X-Requested-With: ngmym'
token=$(grep -o 'setup_token=[^ ]*' "$dir/ngmym.log" | head -1 | cut -d= -f2)
pw="demo-$(head -c9 /dev/urandom | base64 | tr -d '/+=')"
api() { # method path [json]
  if [ $# -ge 3 ]; then curl -sf -b "$J" -c "$J" -H "$H" -H 'Content-Type: application/json' -X "$1" -d "$3" "$A$2"
  else curl -sf -b "$J" -c "$J" -H "$H" -X "$1" "$A$2"; fi
}
api POST /api/v1/setup "{\"token\":\"$token\",\"email\":\"admin@example.com\",\"name\":\"Alex Admin\",\"password\":\"$pw\"}" >/dev/null

# Certificates: uploaded, self-signed (a real server would get them from Let's Encrypt).
cert() { # name domains...
  local name="$1"; shift
  local san; san=$(printf 'DNS:%s,' "$@"); san=${san%,}
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 80 -subj "/CN=$1" -addext "subjectAltName=$san" \
    -keyout "$dir/c.key" -out "$dir/c.crt" 2>/dev/null
  python3 -c 'import json,sys;print(json.dumps({"name":sys.argv[1],"certificate":open(sys.argv[2]).read(),"key":open(sys.argv[3]).read()}))' \
    "$name" "$dir/c.crt" "$dir/c.key" > "$dir/c.json"
  curl -sf -b "$J" -H "$H" -H 'Content-Type: application/json' -d @"$dir/c.json" "$A/api/v1/certificates/custom" | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])'
}
wild=$(cert "example.com wildcard" "*.example.com" "example.com")
org=$(cert "example.org" "example.org" "www.example.org")
net=$(cert "status.example.net" "status.example.net")
mcp=$(cert "mcp.example.com" "mcp.example.com")
rm -f "$dir/c.key" "$dir/c.crt" "$dir/c.json"

office=$(api POST /api/v1/access-lists '{"name":"Office networks","satisfy_any":false,"rules":[{"action":"allow","cidr":"198.51.100.0/24"},{"action":"allow","cidr":"203.0.113.0/24"}],"users":[]}' | python3 -c 'import json,sys;d=json.load(sys.stdin);print((d.get("item") or d)["id"])')
api POST /api/v1/access-lists '{"name":"Staff login","satisfy_any":true,"rules":[],"users":[{"username":"staff","password":"a long demo password"}]}' >/dev/null

# Hosts 1 to 7 match test/ui/sample-traffic.py.
bots='{"categories":{"ai":"block","seo":"limit","scanner":"block","empty":"block"},"verify_crawlers":true,"block_probes":true,"auto_ban":true,"robots_txt":true}'
host() { api POST /api/v1/proxy-hosts "$1" >/dev/null; }
host "{\"domains\":[\"app.example.com\"],\"upstreams\":[{\"host\":\"10.0.0.11\",\"port\":8080},{\"host\":\"10.0.0.12\",\"port\":8080}],\"certificate_id\":$wild,\"ssl_forced\":true,\"hsts\":true,\"websockets\":true,\"options\":{\"bots\":$bots,\"gzip\":true}}"
host "{\"domains\":[\"api.example.com\"],\"upstreams\":[{\"host\":\"10.0.0.12\",\"port\":8080}],\"certificate_id\":$wild,\"ssl_forced\":true,\"options\":{\"rate_limit_rps\":20,\"rate_limit_burst\":40}}"
host "{\"domains\":[\"grafana.example.com\"],\"upstreams\":[{\"host\":\"10.0.0.13\",\"port\":3000}],\"certificate_id\":$wild,\"ssl_forced\":true,\"websockets\":true,\"access_list_id\":$office}"
host "{\"domains\":[\"example.org\",\"www.example.org\"],\"upstreams\":[{\"host\":\"10.0.0.14\",\"port\":8080}],\"certificate_id\":$org,\"ssl_forced\":true,\"caching\":true,\"options\":{\"bots\":$bots}}"
host "{\"domains\":[\"git.example.com\"],\"upstreams\":[{\"host\":\"10.0.0.15\",\"port\":3000}],\"certificate_id\":$wild,\"ssl_forced\":true,\"options\":{\"max_body_mb\":512}}"
host "{\"domains\":[\"status.example.net\"],\"upstreams\":[{\"host\":\"10.0.0.16\",\"port\":8080}],\"certificate_id\":$net,\"ssl_forced\":true}"
host "{\"domains\":[\"intranet.corp.example\"],\"upstreams\":[{\"host\":\"10.0.0.17\",\"port\":80}],\"access_list_id\":$office}"
host '{"domains":["parked.example.net"],"mode":"static","files":[{"path":"index.html","body":"<h1>This domain is parked.</h1>"}],"enabled":true}'

api POST /api/v1/streams '{"listen_port":15432,"tcp":true,"udp":false,"forward_host":"10.0.0.20","forward_port":5432,"enabled":true}' >/dev/null 2>&1 || true

# People, applications, single sign-on, the MCP service, bans.
api POST /api/v1/users '{"email":"sam@example.com","name":"Sam","password":"a long demo password","roles":["config_write","analytics","mcp"],"scope":["*.example.com"]}' >/dev/null
api POST /api/v1/users '{"email":"robin@example.com","name":"Robin","password":"a long demo password","roles":["analytics"],"scope":["*"]}' >/dev/null
api PUT /api/v1/auth/providers '[{"id":"corp","label":"Corp SSO","issuer":"https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0","client_id":"5f1c2b9e-ngmym-demo","client_secret":"demo","enabled":true}]' >/dev/null
api POST /api/v1/oauth/clients '{"name":"Status board","redirect_uris":["https://board.example.com/callback"],"grants":["authorization_code"],"scopes":["openid","profile","email","offline_access","hosts:read","analytics:read"]}' >/dev/null
api POST /api/v1/oauth/clients '{"name":"Backup job","confidential":true,"grants":["client_credentials"],"scopes":["hosts:read","nginx:read","certs:read"]}' >/dev/null
api PUT /api/v1/mcp "{\"enabled\":true,\"fqdn\":\"mcp.example.com\",\"port\":$((28043 + 100 * i)),\"certificate_id\":$mcp}" >/dev/null
api POST /api/v1/bots/bans '{"addr":"192.0.2.66","minutes":60}' >/dev/null
api POST /api/v1/bots/bans '{"addr":"198.51.100.200","minutes":240}' >/dev/null

python3 "$here/sample-traffic.py" "$dir/run/access.sock" 6 >/dev/null
sleep 3
echo "$pw"
