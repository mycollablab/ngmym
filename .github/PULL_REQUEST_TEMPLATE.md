## What this changes

<!-- What is different for someone using ngmym, and why. -->

## How it was tested

<!-- Tests added or changed, and what you ran: `make race`, the lite build
     (`CGO_ENABLED=0 go test -tags lite ./...`), a browser walkthrough, a real
     install. Say what you did not test. -->

## Checklist

- [ ] `gofmt`, `go vet` and `cd web && npm run check` are clean
- [ ] Behaviour that changed has a test
- [ ] Input that reaches nginx's configuration is validated in `internal/validate`
- [ ] `README.md` and `docs/DESIGN.md` say what the code now does
