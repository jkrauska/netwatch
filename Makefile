BINARY := netwatch
PKG    := ./cmd/netwatch

.PHONY: all build test run clean

all: build test

build:
	go build -o $(BINARY) $(PKG)

test:
	go test ./...

run: build
	./$(BINARY) $(ARGS)

clean:
	rm -f $(BINARY)
	go clean

# ---- systemd deploy (Debian host or LXC) -----------------------------------
# Keep your own host out of the repo: put `DEPLOY_HOST = root@myhost` in
# local.mk, which is gitignored. See deploy/.
-include local.mk
DEPLOY_HOST ?=
LINUX_BIN   := netwatch-linux-amd64

.PHONY: build-linux deploy-check deploy-install deploy

build-linux:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o $(LINUX_BIN) $(PKG)

deploy-check:
	@test -n "$(DEPLOY_HOST)" || { echo "set DEPLOY_HOST=root@host (or put it in local.mk)"; exit 1; }

# One-time: service user, ping-socket sysctl, systemd unit.
deploy-install: deploy-check
	ssh $(DEPLOY_HOST) 'rm -rf /tmp/netwatch-deploy && mkdir -p /tmp/netwatch-deploy'
	scp -q deploy/install.sh deploy/netwatch.service $(DEPLOY_HOST):/tmp/netwatch-deploy/
	ssh $(DEPLOY_HOST) 'bash /tmp/netwatch-deploy/install.sh && rm -rf /tmp/netwatch-deploy'

# Cross-compile a static binary, install it, restart the service.
deploy: deploy-check build-linux
	scp -q $(LINUX_BIN) $(DEPLOY_HOST):/usr/local/bin/netwatch.new
	ssh $(DEPLOY_HOST) 'chmod 755 /usr/local/bin/netwatch.new && mv /usr/local/bin/netwatch.new /usr/local/bin/netwatch && systemctl restart netwatch && sleep 3 && systemctl is-active netwatch'
