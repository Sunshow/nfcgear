APP_NAME := NFCGear
VERSION ?= 0.1.0
CLEAN_VERSION := $(patsubst v%,%,$(VERSION))
CODESIGN_IDENTITY ?= -

.PHONY: dev run build dmg windows linux test clean

dev:
	CGO_ENABLED=0 go tool mygo dev

run:
	CGO_ENABLED=0 go run .

test:
	CGO_ENABLED=0 go vet ./...
	CGO_ENABLED=0 go test -count=1 ./...

build:
	CGO_ENABLED=0 go tool mygo build -version "$(CLEAN_VERSION)" -sign "$(CODESIGN_IDENTITY)" -skip-dmg

dmg:
	CGO_ENABLED=0 go tool mygo build -platform "darwin/arm64,darwin/amd64" -version "$(CLEAN_VERSION)" -sign "$(CODESIGN_IDENTITY)"

windows:
	CGO_ENABLED=0 go tool mygo build -platform "windows/amd64,windows/arm64" -version "$(CLEAN_VERSION)"

linux:
	CGO_ENABLED=0 go tool mygo build -platform "linux/amd64,linux/arm64" -version "$(CLEAN_VERSION)"

clean:
	rm -rf build .mygo dist dist-stage dist-release mygo_windows_*.syso
