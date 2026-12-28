#!/usr/bin/env python3
"""Renders the endpoint reference of site/api.html from the Postman collection.

    python3 site/gen-api.py

Replaces what is between <!-- reference:start --> and <!-- reference:end -->
in site/api.html. The "Needs" column follows the scope rules of
internal/api/scopes.go (requiredScope): an area's :read scope for reading,
:write for changing, admin for administrator-only routes and for anything
outside an area. internal/api/docs_test.go checks that every request in the
collection reaches a real route.
"""
import html, json, os, re

here = os.path.dirname(os.path.abspath(__file__))
coll = json.load(open(os.path.join(here, 'ngmym.postman_collection.json')))

AREAS = [('/api/v1/proxy-hosts', 'hosts'), ('/api/v1/redirection-hosts', 'hosts'), ('/api/v1/dead-hosts', 'hosts'),
         ('/api/v1/streams', 'hosts'), ('/api/v1/access-lists', 'hosts'), ('/api/v1/error-pages', 'hosts'),
         ('/api/v1/certificates', 'certs'), ('/api/v1/acme-cas', 'certs'), ('/api/v1/dns-credentials', 'certs'),
         ('/api/v1/dns-providers', 'certs'), ('/api/v1/nginx', 'nginx'), ('/api/v1/admin-site', 'nginx'),
         ('/api/v1/cluster/sync', 'nginx'), ('/api/v1/bots', 'bots'), ('/api/analytics', 'analytics'),
         ('/api/graphql', 'analytics'), ('/metrics', 'analytics')]

# Account routes that need a signed-in browser (guard level "auth", refused
# to tokens: see bearerAccountRoute in internal/api/api.go).
SESSION = [r'^/api/v1/auth/(password|logout|identities(/.*)?)$', r'^/api/v1/tokens(/.*)?$', r'^/api/v1/oauth/(consents(/.*)?|authorize)$']
# Routes any signed-in account or token may use for itself.
ACCOUNT = [r'^GET /api/v1/auth/me$', r'^GET /api/v1/settings$', r'^GET /api/v1/cluster$', r'^GET /api/v1/oauth/scopes$']
# Administrator-only routes inside an area (guard level "admin": admin scope).
ADMIN = [r'^(PUT|DELETE) /api/v1/error-pages', r'^DELETE /api/v1/(acme-cas|dns-credentials)/', r'^POST /api/v1/(acme-cas|dns-credentials|dns-providers/reload)$',
         r'^PUT /api/v1/admin-site$', r'^GET /api/v1/nginx/logs', r'^POST /api/v1/nginx/(reload|restart|stop|start)$',
         r'^(POST|DELETE) /api/v1/bots/bans']
# Public routes (no sign-in) that carry no auth in the collection anyway.
PUBLIC = [r'^/healthz$', r'^/api/v1/setup$', r'^POST /api/v1/auth/login$', r'^/oauth/(token|revoke|register|jwks|userinfo)$',
          r'^GET /\.well-known/', r'^GET /api/v1/auth/(providers/public|signin-error)$']


def needs(method, path, noauth):
    key = method + ' ' + path
    m = lambda pats: any(re.search(p, key) or re.search(p, path) for p in pats)
    if m(PUBLIC):
        if path == '/oauth/userinfo':
            return 'access token (openid)'
        if path == '/oauth/register':
            return 'none (MCP address)'
        if path in ('/oauth/token', '/oauth/revoke'):
            return 'client credentials'
        return 'none'
    if m(SESSION):
        return 'browser session'
    if m(ACCOUNT):
        return 'any account'
    if m(ADMIN):
        return 'admin'
    for prefix, area in AREAS:
        if path == prefix or path.startswith(prefix + '/'):
            if area == 'analytics':
                return 'analytics:read'
            return area + (':read' if method in ('GET', 'HEAD') else ':write')
    return 'admin'


def slug(s):
    return re.sub(r'[^a-z0-9]+', '-', s.lower()).strip('-')


def code_path(raw):
    p = raw.replace('{{base_url}}', '')
    p = re.sub(r'\{\{([a-z_]+)\}\}', r'{\1}', p)
    return html.escape(p)


groups = [g for g in coll['item'] if g['name'] != 'Start here']
out = ['<section id="reference">', '  <h2>Endpoint reference</h2>',
       '  <p class="gdesc">The Postman collection has an example body for every request that takes one. Paths in braces are ids. '
       '"Needs" is the scope a token must carry (a browser session has the scopes of its user\'s roles); "admin" also needs an administrator; "browser session" routes refuse tokens.</p>',
       '  <nav class="toc" aria-label="Groups">' + '\n    '.join(f'<a href="#{slug(g["name"])}">{html.escape(g["name"])}</a>' for g in groups) + '</nav>']
for g in groups:
    out.append(f'<section class="group" id="{slug(g["name"])}"><h3>{html.escape(g["name"])}</h3>')
    if g.get('description'):
        out.append(f'<p class="gdesc">{html.escape(g["description"])}</p>')
    out.append('<div class="tablewrap"><table><thead><tr><th>Request</th><th>What it does</th><th>Needs</th></tr></thead><tbody>')
    for it in g['item']:
        r = it['request']
        raw = r['url']['raw'] if isinstance(r['url'], dict) else r['url']
        path = re.sub(r'\{\{[a-z_]+\}\}', '1', raw.replace('{{base_url}}', '')).split('?')[0]
        noauth = (r.get('auth') or {}).get('type') == 'noauth'
        desc = html.escape(r.get('description') or '')
        out.append(f'<tr><td class="ep"><span class="m {r["method"].lower()}">{r["method"]}</span><code>{code_path(raw)}</code></td>'
                   f'<td><b>{html.escape(it["name"])}</b> {desc}</td><td class="lv">{needs(r["method"], path, noauth)}</td></tr>')
    out.append('</tbody></table></div></section>')
out.append('</section>')

page_path = os.path.join(here, 'api.html')
page = open(page_path).read()
start, end = '<!-- reference:start -->', '<!-- reference:end -->'
if start not in page:
    # First run: put the markers around the existing reference section.
    i = page.index('<section id="reference">')
    j = page.index('</main>')
    page = page[:i] + start + '\n' + page[i:j].rstrip() + '\n' + end + '\n\n' + page[j:]
i, j = page.index(start) + len(start), page.index(end)
page = page[:i] + '\n' + '\n'.join(out) + '\n' + page[j:]
open(page_path, 'w').write(page)
print('reference: %d groups, %d requests' % (len(groups), sum(len(g['item']) for g in groups)))
