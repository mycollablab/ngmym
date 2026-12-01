# Extending ngmym: certificate authorities and DNS providers

Both are open to extension. Neither needs a rebuild of ngmym unless you choose
to compile a provider in.

## Certificate authorities

Any CA that speaks ACME can be added in the UI or with the API. Let's Encrypt
and its staging environment are built in.

```
POST /api/v1/acme-cas
{
  "name": "zerossl",                                  // stable key, used when requesting certificates
  "label": "ZeroSSL",
  "directory_url": "https://acme.zerossl.com/v2/DV90",
  "eab_kid": "...", "eab_hmac": "...",                // only if the CA requires external account binding
  "ca_cert": "-----BEGIN CERTIFICATE-----..."         // only for a private CA (step-ca, Pebble, ...)
}
```

Request a certificate from it with `"ca": "zerossl"` in
`POST /api/v1/certificates`. The EAB key is stored encrypted and never
returned. A CA cannot be deleted while it still has certificates.

## DNS providers (for DNS-01 challenges and wildcard certificates)

A provider is a plugin: a type with configuration fields. Users create named
credentials of a type; the values are stored encrypted. `GET
/api/v1/dns-providers` lists the types with their fields, which is what the
UI builds its forms from.

There are three ways to add a provider.

### 1. Executable plugin (no rebuild)

Put an executable and a JSON manifest into `/etc/ngmym/plugins/dns/`
(`plugins_dir` in `ngmym.yaml`). `example.sh` and `example.json` in this
directory are a working template that documents the calling convention.

Rules ngmym enforces, because whoever can write to that directory can run code
as the ngmym user:

- the directory and the command must not be writable by group or others;
- the command is a regular file in that directory (no path, no symlink);
- the type name must not collide with a built-in one;
- manifest keys are checked strictly, so a typo is reported, not ignored.

Plugins that fail a rule are skipped and listed under `problems` in
`GET /api/v1/dns-providers`. After installing a plugin, `POST
/api/v1/dns-providers/reload` picks it up without a restart.

### 2. Webhook (no rebuild, no code on the ngmym host)

The built-in `webhook` type calls an HTTP service you run:

```
POST <endpoint>/present   {"fqdn": "_acme-challenge.example.com.", "value": "..."}
POST <endpoint>/cleanup   {"fqdn": "_acme-challenge.example.com.", "value": "..."}
```

with optional HTTP basic authentication.

### 3. Compiled in (Go)

Add a file to `internal/acme` that calls `RegisterDNSPlugin` from `init`,
exactly as `route53` and `webhook` do in `plugins.go`. The lego library has
ready-made providers for over a hundred DNS services; wrapping one is about
twenty lines:

```go
func init() {
    RegisterDNSPlugin(DNSPlugin{
        Type:  "cloudflare",
        Label: "Cloudflare",
        Fields: []Field{{Name: "api_token", Label: "API token", Secret: true, Required: true}},
        New: func(cfg map[string]string) (challenge.Provider, error) {
            c := cloudflare.NewDefaultConfig()
            c.AuthToken = cfg["api_token"]
            return cloudflare.NewDNSProviderConfig(c)
        },
    })
}
```
