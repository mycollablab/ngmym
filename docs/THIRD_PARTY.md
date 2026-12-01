# Third-party software

ngmym is built from the following libraries. Each is used under its own
licence, which permits this use; the full texts are in each project's
repository and in the Go module cache or `web/node_modules` after a build.

## In the binary

| Library | Used for | Licence |
|---|---|---|
| [DuckDB](https://duckdb.org) via `github.com/duckdb/duckdb-go/v2` | analytics database (not in the lite build) | MIT |
| `github.com/go-acme/lego/v4` | certificates from ACME authorities, DNS providers | MIT |
| `modernc.org/sqlite` | configuration database | BSD-3-Clause |
| `github.com/graph-gophers/graphql-go` | GraphQL API for analytics | BSD-2-Clause |
| `github.com/valyala/fastjson` | parsing access-log lines | MIT |
| `github.com/GehirnInc/crypt` | password hashes for nginx basic authentication | BSD-2-Clause |
| `gopkg.in/yaml.v3` | configuration file | MIT and Apache-2.0 |
| `golang.org/x/crypto`, `net`, `sync`, `sys`, `term` | Go supplementary libraries | BSD-3-Clause |

These bring further libraries with them (for example the AWS SDK through
lego); `go list -m all` lists every module and version.

## In the web interface

| Library | Used for | Licence |
|---|---|---|
| [Svelte](https://svelte.dev) | interface framework | MIT |
| [uPlot](https://github.com/leeoniya/uPlot) | charts | MIT |

Vite, TypeScript and svelte-check are used to build and check the interface
and are not part of what is shipped.

## At run time, not included

ngmym manages [nginx](https://nginx.org) (BSD-2-Clause), which you install
yourself.
