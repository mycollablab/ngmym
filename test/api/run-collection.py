#!/usr/bin/env python3
"""Runs a Postman collection in order against a server: substitutes {{variables}}, sends the
collection's bearer token, and stores ids the way the collection's own test scripts do."""
import json, re, sys, urllib.request, urllib.error
col = json.load(open(sys.argv[1])); base, token = sys.argv[2], open(sys.argv[3]).read().strip()
var = {v["key"]: v["value"] for v in col["variable"]}; var.update(base_url=base, token=token)
sub = lambda s: re.sub(r"\{\{(\w+)\}\}", lambda m: str(var.get(m.group(1), "")), s)
bad = 0
for folder in col["item"]:
    for it in folder["item"]:
        r = it["request"]; url = sub(r["url"]["raw"])
        hdr = {h["key"]: sub(h["value"]) for h in r["header"]}
        if r.get("auth", {}).get("type") != "noauth": hdr["Authorization"] = "Bearer " + token
        data = sub(r["body"]["raw"]).replace("example.com", "collection-test.example").encode() if "body" in r else None
        try:
            resp = urllib.request.urlopen(urllib.request.Request(url, data=data, method=r["method"], headers=hdr), timeout=30)
            code, body = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            code, body = e.code, e.read()
        for ev in it.get("event", []):
            for line in ev["script"]["exec"]:
                m = re.search(r"collectionVariables.set\('(\w+)'", line)
                if m and code < 300:
                    j = json.loads(body); var[m.group(1)] = (j.get("item") or j)["id"]
        ok = code < 300
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {code} {folder['name']} / {it['name']}" + ("" if ok else f"   {r['method']} {url}  {body[:160].decode(errors='replace')}"))
print("failed:", bad)
