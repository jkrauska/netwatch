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

EERO_NETWORK ?=
EEROCTL_DIR  ?= $(HOME)/.config/eeroctl

.PHONY: build-linux deploy-check deploy-install deploy deploy-eero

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

# Optional: eero DHCP names + reservations. Installs eeroctl on the host and
# copies this machine's eeroctl session (log in here first with
# `eero auth login --no-keyring`). Set EERO_NETWORK in local.mk. Reinstalls the
# unit too, since older units don't read /etc/default/netwatch.
deploy-eero: deploy-check
	@test -f $(EEROCTL_DIR)/cookies.json || { echo "no eeroctl session in $(EEROCTL_DIR); run: eero auth login --no-keyring"; exit 1; }
	ssh $(DEPLOY_HOST) 'rm -rf /tmp/netwatch-deploy && mkdir -p -m 700 /tmp/netwatch-deploy/eeroctl'
	scp -q deploy/install-eero.sh deploy/netwatch.service $(DEPLOY_HOST):/tmp/netwatch-deploy/
	scp -q $(EEROCTL_DIR)/config.json $(EEROCTL_DIR)/cookies.json $(DEPLOY_HOST):/tmp/netwatch-deploy/eeroctl/
	ssh $(DEPLOY_HOST) 'install -m 644 /tmp/netwatch-deploy/netwatch.service /etc/systemd/system/ && systemctl daemon-reload && EERO_NETWORK=$(EERO_NETWORK) bash /tmp/netwatch-deploy/install-eero.sh; rc=$$?; rm -rf /tmp/netwatch-deploy; exit $$rc'
