#!/usr/bin/env python3
"""Sends invented access-log lines to an ngmym log socket, for screenshots and demos.

    sample-traffic.py <run_dir>/access.sock [hours]

Covers the last `hours` (default 6) for proxy hosts with ids 1 to 7, with a
daily-looking curve, a short incident on host 2, and at the very end a few
requests that leave host 2 "down" and host 4 "failing" in the live column.
Hosts 1 and 4 use bot protection: a share of their requests is stopped
(AI crawlers, probe paths, a fake Googlebot, banned addresses), which feeds
the dashboard's "Stopped by bot protection" panel. Page views carry the
headers visitor analytics reads (fetch destination, content type, language).
Addresses are from the documentation ranges; nothing here is real traffic.
"""
import json, math, random, socket, sys, time

sock_path = sys.argv[1]
span = float(sys.argv[2]) * 3600 if len(sys.argv) > 2 else 6 * 3600
hosts = {1: ('app.example.com', 30), 2: ('api.example.com', 38), 3: ('grafana.example.com', 4), 4: ('example.org', 14),
         5: ('git.example.com', 7), 6: ('status.example.net', 5), 7: ('intranet.corp.example', 2)}
paths = {1: ['/', '/dashboard', '/login', '/static/app.js', '/static/app.css', '/img/logo.svg', '/settings', '/projects/42'],
         2: ['/v1/users', '/v1/orders', '/v1/orders/1184', '/v1/search', '/v1/sessions', '/health', '/v1/invoices'],
         3: ['/d/overview', '/api/ds/query', '/api/live/ws', '/login'],
         4: ['/', '/about', '/blog/', '/blog/moving-to-nginx', '/contact', '/feed.xml', '/wp-login.php'],
         5: ['/team/web.git/info/refs', '/team/web', '/team/api/pulls', '/user/login'], 6: ['/', '/api/status', '/history'],
         7: ['/', '/wiki/Onboarding', '/files/handbook.pdf']}
agents = (["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"] * 5
          + ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15"] * 3
          + ["Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1"] * 3
          + ["Mozilla/5.0 (X11; Linux x86_64; rv:143.0) Gecko/20100101 Firefox/143.0"] * 2
          + ["curl/8.5.0", "Go-http-client/2.0", "python-requests/2.32", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "git/2.47.0"])
random.seed(7)
ips = ([f"203.0.113.{random.randint(1, 254)}" for _ in range(60)] + [f"198.51.100.{random.randint(1, 254)}" for _ in range(40)]
       + [f"192.0.2.{random.randint(1, 254)}" for _ in range(25)])
weights = [random.paretovariate(1.2) for _ in ips]
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.connect(sock_path)
now = time.time()
start = now - span
sent = 0


langs = ["en-US,en;q=0.9"] * 5 + ["de-DE,de;q=0.9,en;q=0.8"] * 2 + ["fr-FR,fr;q=0.9", "es-ES,es;q=0.9", "nl-NL,nl;q=0.9", "ja-JP,ja;q=0.9"]
referrers = ["https://www.google.com/"] * 4 + ["https://duckduckgo.com/", "https://news.ycombinator.com/", "https://github.com/", "https://t.co/x"]
browsers = [a for a in agents if a.startswith("Mozilla/5.0 (") and "bot" not in a.lower()]


def send(t, h, status, path, rt, upstream=True, method='GET', blk='', ua=None):
    global sent
    ua = ua or random.choice(agents)
    page = method == 'GET' and status == 200 and ua in browsers and '.' not in path.rsplit('/', 1)[-1] and not path.startswith(('/api', '/v1'))
    ref = "-"
    if page and random.random() < 0.25:
        ref = random.choice(referrers)
    elif random.random() < 0.6:
        ref = f"https://{hosts[h][0]}/"
    line = {"t": round(t, 3), "h": str(h), "host": hosts[h][0], "ip": random.choices(ips, weights)[0], "m": method, "u": path,
            "p": random.choice(["HTTP/2.0"] * 4 + ["HTTP/1.1", "HTTP/3.0"]), "sch": "https", "s": status,
            "bs": random.randint(300, 90000) if status == 200 else random.randint(150, 900), "bbs": 0, "rl": random.randint(250, 1400),
            "rt": round(rt, 3), "ut": f"{rt * 0.92:.3f}" if upstream else "-", "us": str(status) if upstream else "-",
            "ua_addr": f"10.0.0.{10 + h}:8080" if upstream else "-", "cs": "-", "tls": random.choice(["TLSv1.3"] * 9 + ["TLSv1.2"]),
            "sfd": "document" if page else ("empty" if ua in browsers else "-"), "ct": "text/html; charset=utf-8" if page else "-",
            "al": random.choice(langs) if ua in browsers else "-", "blk": blk,
            "ref": ref, "ua": ua, "rid": "%032x" % random.getrandbits(128)}
    msg = ("<190>" + time.strftime("%b %e %H:%M:%S", time.localtime(t)) + " ngmym: " + json.dumps(line, separators=(',', ':'))).encode()
    for _ in range(50):
        try:
            s.send(msg)
            break
        except OSError:
            time.sleep(0.01)
    sent += 1
    if sent % 400 == 0:
        time.sleep(0.01)


ids, hw = list(hosts), [hosts[h][1] for h in hosts]
t = start
while t < now - 120:
    x = (t - start) / span
    rate = max(0.6, 3.2 + 2.2 * math.sin(x * math.pi * 1.3 - 0.6) + 1.4 * math.sin(x * math.pi * 9) + (5 if 0.62 < x < 0.66 else 0))
    t += random.expovariate(rate)
    h = random.choices(ids, hw)[0]
    incident = 0.62 < x < 0.66 and h == 2
    r = random.random()
    if incident:
        status = 502 if r < 0.45 else 504 if r < 0.55 else 200
    else:
        status = (200 if r < 0.86 else 304 if r < 0.91 else 301 if r < 0.93 else 404 if r < 0.965 else 401 if r < 0.978
                  else 403 if r < 0.985 else 499 if r < 0.99 else 500 if r < 0.996 else 502)
    path = random.choice(paths[h])
    if path == '/wp-login.php':
        status = 404
    method = 'POST' if ('login' in path or 'sessions' in path or 'query' in path) and random.random() < 0.7 else \
        random.choices(['GET', 'POST', 'PUT', 'DELETE', 'HEAD'], [80, 10, 4, 2, 4])[0]
    rt = random.lognormvariate(-3.4 if h != 2 else -2.9, 0.8) * (6 if incident else 1)
    # Hosts 1 and 4 have bot protection: some requests are stopped by nginx.
    if h in (1, 4) and random.random() < 0.06:
        kind = random.choices(['ai', 'probe', 'fake', 'banned', 'scanner'], [5, 3, 1, 2, 1])[0]
        if kind == 'ai':
            send(t, h, 403, path, 0.0, False, 'GET', 'bot:ai', random.choice(["Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)",
                 "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", "CCBot/2.0 (https://commoncrawl.org/faq/)", "Bytespider"]))
        elif kind == 'probe':
            send(t, h, 444, random.choice(['/.env', '/.git/config', '/wp-login.php', '/phpmyadmin/', '/xmlrpc.php']), 0.0, False, 'GET', 'probe', "Mozilla/5.0 zgrab/0.x")
        elif kind == 'fake':
            send(t, h, 403, path, 0.0, False, 'GET', 'fake_crawler', "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
        elif kind == 'scanner':
            send(t, h, 403, path, 0.0, False, 'GET', 'bot:scanner', "sqlmap/1.8")
        else:
            send(t, h, 403, path, 0.0, False, 'GET', 'banned')
        continue
    send(t, h, status, path, rt, status not in (301, 404, 403, 401) or random.random() < 0.5, method)

# The last two minutes decide the live column: host 2 down, host 4 failing, the rest up.
for i in range(30):
    for h in ids:
        status = 502 if h == 2 else (504 if h == 4 and i % 5 < 3 else 200)
        send(now - 3 - i * 3.5 - h * 0.1, h, status, random.choice(paths[h]), 0.05)
print("sent", sent)
