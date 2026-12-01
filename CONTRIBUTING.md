# Contributing

Bug reports, fixes and improvements are welcome. For anything larger than a
fix, open an issue first so the approach can be agreed before you write it.

## Building

You need Go 1.26 or newer, Node 22 or newer, and gcc/g++ (for the analytics
database; the lite build needs neither gcc nor g++).

```sh
make build    # web interface, then bin/ngmym
make lite     # bin/ngmym-lite, the build without analytics
make go       # bin/ngmym only, with a placeholder page instead of the interface
```

## Tests

```sh
make race                                        # everything, with the race detector
CGO_ENABLED=0 go test -tags lite ./...           # the build without analytics
cd web && npm run check                          # type-check the interface
```

Many tests drive a real nginx, and the certificate tests use Let's Encrypt's
test server. They skip themselves when the tools are missing, so install them
or a green run proves little:

```sh
sudo apt install nginx libnginx-mod-stream
go install github.com/letsencrypt/pebble/v2/cmd/pebble@latest \
           github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@latest
```

`test/ui/` holds browser walkthroughs (Playwright) that click through the
interface and confirm each change with real requests through nginx. They are
run by hand: `test/ui/scratch-instance.sh` starts a throwaway ngmym with its
own nginx, without root, and each script's header says what it expects.

`test/no-avx-check.sh` builds and tests the lite build and, with `--install`,
checks a real installation. It is meant for machines whose CPU lacks AVX.

## How changes get in

`main` accepts changes only through pull requests, for maintainers too. A
pull request can be merged when CI (x86-64 and arm64), the dependency checks
and CodeQL have passed on it; history is kept linear, so merges are squashed
or rebased. The rules are in `.github/rulesets/`.

## Conventions

- `gofmt`, `go vet` and `npm run check` must be clean.
- A change in behaviour comes with a test. Where nginx is involved, prefer a
  test against a real nginx over one that inspects generated text.
- Anything that reaches nginx's configuration from user input is validated in
  `internal/validate`. Do not build configuration from unchecked strings.
- User-facing text is plain and specific: say what happened and what to do.
- A change people will notice gets a line in `CHANGELOG.md`.
- `docs/DESIGN.md` is the design document. When the code departs from it, or a
  decision is made, record it there.

## Licence

By contributing you agree that your contribution is licensed under the MIT
licence in `LICENSE`.
