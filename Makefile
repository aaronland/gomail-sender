GOMOD=$(shell test -f "go.work" && echo "readonly" || echo "vendor")
LDFLAGS=-s -w

CWD=$(shell pwd)

vuln:
	govulncheck -show verbose ./...


cli:
	go build -mod $(GOMOD) -ldflags="$(LDFLAGS)" -o bin/send cmd/send/main.go
