VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
# The DuckDB bindings link with an explicit -lstdc++, which -static-libstdc++
# does not affect. Putting a directory that holds only libstdc++.a first on
# the search path makes the linker take the static archive, so the binary
# depends on glibc alone.
STATICLIBS := $(CURDIR)/bin/staticlibs
LDFLAGS := -s -w -X main.version=$(VERSION) -extldflags "-L$(STATICLIBS) -static-libgcc"

.PHONY: build web go lite test race fuzz loadgen clean

# build = frontend, then the binary that embeds it. Node is needed for the
# frontend only; "make go" builds a binary with a placeholder page instead.
build: web go

web:
	cd web && npm ci --no-audit --no-fund && npm run check && npm run build

go:
	mkdir -p $(STATICLIBS)
	ln -sf "$$(g++ -print-file-name=libstdc++.a)" $(STATICLIBS)/libstdc++.a
	CGO_ENABLED=1 go build -trimpath -ldflags '$(LDFLAGS)' -o bin/ngmym ./cmd/ngmym

# The build without the analytics database: pure Go, no C toolchain, and it
# runs on CPUs without AVX, where the full build cannot even start.
lite:
	CGO_ENABLED=0 go build -trimpath -tags lite -ldflags '-s -w -X main.version=$(VERSION)-lite' -o bin/ngmym-lite ./cmd/ngmym

test:
	go test ./...

race:
	go test -race ./...

fuzz:
	go test -run '^$$' -fuzz FuzzParse -fuzztime 30s ./internal/ingest

loadgen:
	go build -o bin/loadgen ./test/loadgen

clean:
	rm -rf bin
