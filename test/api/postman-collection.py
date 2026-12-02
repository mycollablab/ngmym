#!/usr/bin/env python3
"""Builds the Postman collection for the ngmym API.  usage: gen.py <out.json> [--runnable]
--runnable leaves out the requests that are unsafe to fire blindly (see SKIP)."""
import json, sys

SAVE = "const j = pm.response.json(); pm.collectionVariables.set('%s', (j.item || j).id);"
OK = "pm.test('succeeds', () => pm.expect(pm.response.code).to.be.below(300));"

def req(name, method, path, desc="", body=None, query=None, save=None, auth=True, skip=False, raw=None):
    url = {"raw": "{{base_url}}" + path, "host": ["{{base_url}}"], "path": [p for p in path.strip("/").split("/")]}
    if query:
        url["query"] = [{"key": k, "value": str(v), **({"description": d} if d else {}), **({"disabled": True} if off else {})} for (k, v, d, off) in query]
        url["raw"] += "?" + "&".join(f"{k}={v}" for (k, v, d, off) in query if not off)
    r = {"method": method, "header": [], "url": url, "description": desc}
    if body is not None:
        r["header"].append({"key": "Content-Type", "value": "application/json"})
        r["body"] = {"mode": "raw", "raw": raw if raw is not None else json.dumps(body, indent=2), "options": {"raw": {"language": "json"}}}
    if not auth:
        r["auth"] = {"type": "noauth"}
    ev = [OK] + ([SAVE % save] if save else [])
    return {"name": name, "request": r, "event": [{"listen": "test", "script": {"type": "text/javascript", "exec": ev}}], "_skip": skip}

def Q(k, v, d="", off=False): return (k, v, d, off)
RANGE = [Q("from", "-6h", "Start: RFC 3339 or relative to now. Default -1h."), Q("to", "now", "End. Default now.", True),
         Q("host_id", "{{host_id}}", "Only this proxy host.", True), Q("status_class", "5", "2, 3, 4 or 5.", True),
         Q("method", "GET", "", True), Q("path_prefix", "/api", "", True),
         Q("nodes", "all", "In a cluster: node ids separated by commas, or all. Default: this node.", True)]

def crud(title, path, var, create, update, note=""):
    return {"name": title, "description": note, "item": [
        req("List", "GET", path),
        req("Create", "POST", path, "The change is applied to nginx at once. If nginx rejects it, nothing is saved and the answer is 422 with nginx's message.", create, save=var),
        req("Update", "PUT", path + "/{{%s}}" % var, "Send the whole object.", update),
        req("Delete", "DELETE", path + "/{{%s}}" % var),
    ]}

host = {"domains": ["app.example.com"], "forward_scheme": "http", "upstreams": [{"host": "10.0.0.11", "port": 3000}], "certificate_id": None,
        "access_list_id": None, "enabled": True}
host2 = dict(host, domains=["app.example.com", "www.app.example.com"], upstreams=[{"host": "10.0.0.11", "port": 3000}, {"host": "10.0.0.12", "port": 3000, "backup": True}])

folders = [
 {"name": "Start here", "description": "Check the connection and the token.", "item": [
    req("Health", "GET", "/healthz", "Answers without a token.", auth=False),
    req("Who am I", "GET", "/api/v1/auth/me", "The account behind the token and what it may do."),
 ]},
 {"name": "Proxy hosts", "item": [
    req("List", "GET", "/api/v1/proxy-hosts"),
    req("Create", "POST", "/api/v1/proxy-hosts", "Adds a host and applies it to nginx. The answer carries the host and the result of the apply. If nginx rejects the host, nothing is saved (422).", host, save="host_id"),
    req("Get", "GET", "/api/v1/proxy-hosts/{{host_id}}"),
    req("Update", "PUT", "/api/v1/proxy-hosts/{{host_id}}", "Send the whole host. Here: a second domain and a backup backend.", host2),
    req("Purge cache", "POST", "/api/v1/proxy-hosts/{{host_id}}/purge-cache", "Empties the response cache of a host that has caching on; 400 for a host without.", skip=True),
    req("Delete", "DELETE", "/api/v1/proxy-hosts/{{host_id}}"),
 ]},
 crud("Redirection hosts", "/api/v1/redirection-hosts", "redirection_id",
      {"domains": ["old.example.com"], "forward_scheme": "https", "forward_domain": "new.example.com", "http_code": 301, "preserve_path": True, "certificate_id": None, "enabled": True},
      {"domains": ["old.example.com"], "forward_scheme": "https", "forward_domain": "new.example.com", "http_code": 302, "preserve_path": False, "certificate_id": None, "enabled": True}),
 crud("404 hosts", "/api/v1/dead-hosts", "dead_host_id",
      {"domains": ["retired.example.com"], "certificate_id": None, "enabled": True},
      {"domains": ["retired.example.com"], "certificate_id": None, "enabled": False}),
 dict(crud("Streams", "/api/v1/streams", "stream_id",
      {"listen_port": 15432, "tcp": True, "udp": False, "forward_host": "db.internal", "forward_port": 5432, "enabled": True},
      {"listen_port": 15432, "tcp": True, "udp": False, "forward_host": "10.0.0.8", "forward_port": 5432, "enabled": True},
      "Raw TCP and UDP forwarding. Needs nginx's stream module."), ),
 crud("Access lists", "/api/v1/access-lists", "access_list_id",
      {"name": "Office", "satisfy_any": False, "rules": [{"action": "allow", "cidr": "10.0.0.0/8"}], "users": []},
      {"name": "Office", "satisfy_any": False, "rules": [{"action": "allow", "cidr": "10.0.0.0/8"}, {"action": "allow", "cidr": "192.168.0.0/16"}],
       "users": [{"username": "alex", "password": "choose a long password"}]},
      "Restrict hosts by visitor address, by login, or both. Assign a list to a proxy host with access_list_id."),
 {"name": "Certificates", "item": [
    req("List", "GET", "/api/v1/certificates"),
    req("Request from Let's Encrypt (DNS validation)", "POST", "/api/v1/certificates",
        "Queues the request and answers at once; poll Get until status is valid, or read last_error. Wildcards need the dns-01 challenge and a DNS credential. A wildcard does not cover the bare domain: ask for both names.",
        {"domains": ["*.example.com", "example.com"], "email": "admin@example.com", "ca": "letsencrypt", "challenge": "dns-01", "dns_credential_id": "{{dns_credential_id}}"},
        save="certificate_id", skip=True, raw='{\n  "domains": ["*.example.com", "example.com"],\n  "email": "admin@example.com",\n  "ca": "letsencrypt",\n  "challenge": "dns-01",\n  "dns_credential_id": {{dns_credential_id}}\n}'),
    req("Request from Let's Encrypt (HTTP validation)", "POST", "/api/v1/certificates", "The domain must already reach this server on port 80 from the internet.",
        {"domains": ["app.example.com"], "email": "admin@example.com", "challenge": "http-01"}, save="certificate_id", skip=True),
    req("Upload a certificate", "POST", "/api/v1/certificates/custom", "The certificate followed by its intermediates, and its private key, both as PEM.",
        {"name": "example.com", "certificate": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n", "key": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n"}, save="certificate_id", skip=True),
    req("Get", "GET", "/api/v1/certificates/{{certificate_id}}", skip=True),
    req("Renew now", "POST", "/api/v1/certificates/{{certificate_id}}/renew", "Also retries a request that failed.", skip=True),
    req("Delete", "DELETE", "/api/v1/certificates/{{certificate_id}}", skip=True),
 ]},
 {"name": "Certificate authorities and DNS", "item": [
    req("List certificate authorities", "GET", "/api/v1/acme-cas"),
    req("Add a certificate authority", "POST", "/api/v1/acme-cas", "Any authority that speaks ACME. eab_kid and eab_hmac are for those that ask for external account binding.",
        {"name": "zerossl", "label": "ZeroSSL", "directory_url": "https://acme.zerossl.com/v2/DV90", "eab_kid": "", "eab_hmac": ""}, save="ca_id", skip=True),
    req("Delete a certificate authority", "DELETE", "/api/v1/acme-cas/{{ca_id}}", skip=True),
    req("List DNS providers", "GET", "/api/v1/dns-providers", "The providers a DNS credential can be made for, with the fields each one takes."),
    req("Reload DNS provider plugins", "POST", "/api/v1/dns-providers/reload", "Picks up plugins added to the plugins directory."),
    req("List DNS credentials", "GET", "/api/v1/dns-credentials", "Secret values are never returned."),
    req("Add a DNS credential (Route 53)", "POST", "/api/v1/dns-credentials", "Stored encrypted.",
        {"name": "AWS", "provider": "route53", "config": {"access_key_id": "AKIA...", "secret_access_key": "...", "region": "", "hosted_zone_id": ""}}, save="dns_credential_id"),
    req("Delete a DNS credential", "DELETE", "/api/v1/dns-credentials/{{dns_credential_id}}"),
 ]},
 {"name": "nginx", "item": [
    req("Status", "GET", "/api/v1/nginx/status", "Whether nginx runs, which generation it serves, and its connection counts."),
    req("Apply now", "POST", "/api/v1/nginx/apply", "Renders the configuration again and reloads nginx. Also ends the hold a rollback leaves."),
    req("Configuration history", "GET", "/api/v1/nginx/revisions"),
    req("Roll back to a revision", "POST", "/api/v1/nginx/revisions/{{revision_id}}/rollback", skip=True),
    req("Get options", "GET", "/api/v1/nginx/options", "The server-wide nginx options."),
    req("Reload", "POST", "/api/v1/nginx/reload", "Administrators only.", skip=True),
    req("Restart", "POST", "/api/v1/nginx/restart", "Administrators only. Drops open connections.", skip=True),
    req("Stop", "POST", "/api/v1/nginx/stop", "Administrators only. Every site goes offline, and so does the admin interface, which is served through nginx.", skip=True),
    req("Start", "POST", "/api/v1/nginx/start", "Administrators only. Use ngmym's direct address (by default http://127.0.0.1:8181) while nginx is stopped.", skip=True),
    req("List log files", "GET", "/api/v1/nginx/logs", "Administrators only."),
    req("Download a log file", "GET", "/api/v1/nginx/logs/error.log", "Administrators only.", skip=True),
    req("Stream status", "GET", "/api/v1/streams/status", "Whether TCP and UDP forwarding is available on this server."),
 ]},
 {"name": "Error pages", "description": "Custom pages by status code. Administrators only.", "item": [
    req("List", "GET", "/api/v1/error-pages"),
    req("Set the page for 502", "PUT", "/api/v1/error-pages/502", "HTML. Scripts and outside resources are blocked when it is served: style it inline.",
        {"body": "<!doctype html><title>Back soon</title><h1>We will be right back</h1>"}),
    req("Remove the page for 502", "DELETE", "/api/v1/error-pages/502"),
 ]},
 {"name": "Analytics", "description": "Read from nginx's access log. Not available in the lite build or with analytics switched off.", "item": [
    req("Summary", "GET", "/api/analytics/summary", "Requests, errors, data sent, distinct clients and response time percentiles for the range.", query=RANGE),
    req("Time series", "GET", "/api/analytics/timeseries", query=[Q("metric", "requests", "requests, bytes, p95 or errors")] + RANGE),
    req("Status codes", "GET", "/api/analytics/status", query=RANGE),
    req("Response times", "GET", "/api/analytics/latency", query=RANGE),
    req("Top", "GET", "/api/analytics/top", query=[Q("dim", "path", "path, host, proxy_host (the id of the proxy host that handled the request), client_ip, user_agent, referer or upstream_addr"), Q("limit", 20, "1 to 100")] + RANGE),
    req("Request log", "GET", "/api/analytics/requests", "Newest first. Pass the answer's next value as before to get the following page.", query=[Q("limit", 100, "1 to 1000"), Q("before", "", "", True)] + RANGE),
    req("Host health", "GET", "/api/analytics/host-health", "How the most recent requests of each host went: sampled (how many were looked at), down (answered 502 or 504), errors_5xx and the time of the last one. The web interface shows a host as failing when more than half are down, and as down above 95%.",
        query=[Q("sample", 20, "How many recent requests per host, 1 to 1000."), Q("from", "-1h", "How far back recent reaches. Default -1h."), Q("nodes", "all", "In a cluster: combine what these nodes saw.", True)]),
    req("Ingest health", "GET", "/api/analytics/ingest", "How many log lines arrived, were stored or were lost."),
    req("GraphQL query", "POST", "/api/graphql", "Several questions in one request. The schema is at /api/graphql/schema.",
        {"query": "query Overview($f: Filter) {\n  summary(filter: $f) { requests errorRate uniqueClients }\n  top(filter: $f, dimension: PATH, limit: 5) { key requests }\n  hosts { id domains }\n}", "variables": {"f": {"from": "-6h"}}}),
    req("GraphQL schema", "GET", "/api/graphql/schema"),
    req("Prometheus metrics", "GET", "/metrics", "For a Prometheus scrape job, with a read-only token."),
 ]},
 {"name": "Cluster", "description": "Several servers with one shared configuration.", "item": [
    req("Status", "GET", "/api/v1/cluster", "The nodes and whether their configurations agree."),
    req("Create a cluster", "POST", "/api/v1/cluster", "Makes this server the first node. url is the address other nodes reach it at.", {"name": "node-1", "url": "https://ngmym-1.example.com"}, skip=True),
    req("Get a join token", "GET", "/api/v1/cluster/token", "Hand it to the server that should join. Treat it like a password.", skip=True),
    req("Join a cluster", "POST", "/api/v1/cluster/join", "Run on the joining server. Its own configuration is replaced by the cluster's, which replace_configuration has to acknowledge.",
        {"token": "ngmymjoin_...", "name": "node-2", "url": "https://ngmym-2.example.com", "replace_configuration": True}, skip=True),
    req("Synchronize now", "POST", "/api/v1/cluster/sync", skip=True),
    req("Choose the node that issues certificates", "PUT", "/api/v1/cluster/certificate-node", "", {"id": "{{node_id}}"}, skip=True),
    req("Remove a node", "DELETE", "/api/v1/cluster/nodes/{{node_id}}", skip=True),
    req("Leave the cluster", "POST", "/api/v1/cluster/leave", "Run on the node that leaves. It keeps a copy of the configuration.", skip=True),
 ]},
 {"name": "Account and administration", "item": [
    req("Settings", "GET", "/api/v1/settings"),
    req("Change analytics retention", "PUT", "/api/v1/settings", "Administrators only.", {"analytics_retention_hours": 72}),
    req("Admin interface", "GET", "/api/v1/admin-site", "Where the admin interface is served and who may reach it."),
    req("Change the admin interface", "PUT", "/api/v1/admin-site", "Administrators only. open true lets any address in; otherwise access_list_id names the access list whose addresses may (null: private networks). A change that would shut out your own address is refused.",
        {"fqdn": "ngmym.example.com", "port": 443, "certificate_id": None, "open": False, "access_list_id": None}, skip=True),
    req("List API tokens", "GET", "/api/v1/tokens"),
    req("Delete an API token", "DELETE", "/api/v1/tokens/{{token_id}}", "Take the id from the list.", skip=True),
    req("List users", "GET", "/api/v1/users", "Administrators only."),
    req("Add a user", "POST", "/api/v1/users", "roles: config_read, config_write, analytics. scope limits the account to domains; leave it empty for everything.",
        {"email": "sam@example.com", "name": "Sam", "password": "choose a long password", "is_admin": False, "roles": ["config_write", "analytics"], "scope": ["*.example.com"]}, save="user_id"),
    req("Change a user", "PUT", "/api/v1/users/{{user_id}}", "disabled true also ends the account's sessions and tokens.",
        {"is_admin": False, "roles": ["config_read"], "scope": [], "disabled": True}),
    req("Delete a user", "DELETE", "/api/v1/users/{{user_id}}"),
    req("Software: installed and on offer", "GET", "/api/v1/system/update", "The installed version, whether this server can be upgraded from the web, and how the last upgrade went. With check=1 it also asks GitHub what is on offer (remembered for an hour; check=now asks again). Administrators only.",
        query=[Q("check", "1", "1, or now to ask GitHub again")], skip=True),
    req("Software: upgrade", "POST", "/api/v1/system/update", "Starts an upgrade to the newest build of a channel: stable (numbered releases) or edge (the newest build before release). Answers 202 at once; ngmym restarts a few seconds later. Follow it with the request above. Administrators only.",
        {"channel": "stable"}, skip=True),
    req("Activity log", "GET", "/api/v1/audit", "Every change made through ngmym, newest first. Administrators only."),
 ]},
 {"name": "Browser sessions", "description": "What the web interface uses instead of a token: a session cookie. Every request that changes something must then carry the header X-Requested-With (any value). Scripts should use a token.", "item": [
    req("Sign in", "POST", "/api/v1/auth/login", "Sets the session cookie.", {"email": "admin@example.com", "password": "..."}, auth=False, skip=True),
    req("Create an API token", "POST", "/api/v1/tokens", "Only possible from a signed-in session, not with another token. The token is shown once, in this answer. scopes is read or write.", {"name": "monitoring", "scopes": "read", "expires_in_days": 90}, save="token_id", auth=False, skip=True),
    req("Change your password", "POST", "/api/v1/auth/password", "", {"current_password": "...", "new_password": "..."}, skip=True),
    req("Sign out", "POST", "/api/v1/auth/logout", skip=True),
 ]},
]
for f in folders:
    for it in f["item"]:
        if it["request"]["method"] != "GET" and "Browser sessions" == f["name"]:
            it["request"]["header"].append({"key": "X-Requested-With", "value": "postman"})

runnable = "--runnable" in sys.argv
for f in folders:
    f["item"] = [i for i in f["item"] if not (runnable and i["_skip"])]
    for i in f["item"]: i.pop("_skip")
folders = [f for f in folders if f["item"]]
col = {
 "info": {"name": "ngmym API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
  "description": "The REST and GraphQL API of ngmym (https://github.com/mycollablab/ngmym).\n\n"
   "Set two collection variables before you start:\n\n"
   "- base_url: the address of your ngmym, such as https://ngmym.example.com\n"
   "- token: an API token, created under Settings in the web interface. A token with scope read can only look; write can change things. A token can do no more than the account that made it.\n\n"
   "With the installer's self-signed certificate, switch off SSL certificate verification in Postman's settings, or give the admin interface a trusted certificate.\n\n"
   "Create requests store the new object's id in a variable (host_id, stream_id and so on), which the Get, Update and Delete requests next to them use. "
   "Requests that change the configuration apply it to nginx straight away."},
 "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}", "type": "string"}]},
 "variable": [{"key": "base_url", "value": "https://ngmym.example.com"}, {"key": "token", "value": ""}] +
             [{"key": k, "value": ""} for k in ("host_id", "redirection_id", "dead_host_id", "stream_id", "access_list_id", "certificate_id", "ca_id", "dns_credential_id", "revision_id", "token_id", "user_id", "node_id")],
 "item": folders,
}
json.dump(col, open(sys.argv[1], "w"), indent=1, ensure_ascii=False)
print(sum(len(f["item"]) for f in folders), "requests in", len(folders), "folders")
