# SPDX-FileCopyrightText: 2026 hc authors
#
# SPDX-License-Identifier: AGPL-3.0-only

.DEFAULT_GOAL := help

DIST_DIR ?= dist
BUILD_VERSION = $(shell bash scripts/version.sh)
GO       ?= go
GOARCH   ?= amd64
DARWIN_ARCH ?= arm64

GOENV   := GOWORK=off GOTOOLCHAIN=local
GOFLAGS := -mod=readonly -trimpath
CLI_LDFLAGS     = -s -w -X github.com/Unique-Lab/hust-connect/internal/version.override=$(BUILD_VERSION)
GUI_LDFLAGS     = $(CLI_LDFLAGS)
WIN_GUI_LDFLAGS = $(GUI_LDFLAGS) -H=windowsgui

.PHONY: help \
	cli gui tun android \
	linux-cli linux-gui linux-tun linux-all \
	linux-arm64-cli linux-arm64-gui linux-arm64-tun \
	windows-cli windows-gui windows-tun windows-all \
	windows-arm64-cli windows-arm64-gui windows-arm64-tun \
	darwin-cli darwin-gui darwin-all \
	package-linux package-windows package-darwin \
	test test-gui clean

help: ## 显示可用构建目标
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-22s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

$(DIST_DIR):
	@mkdir -p $(DIST_DIR)

# Host shortcuts
cli: $(DIST_DIR) ## 构建当前平台 CLI
	$(GOENV) $(GO) build $(GOFLAGS) -ldflags "$(CLI_LDFLAGS)" -o $(DIST_DIR)/hust-connect ./cmd/hust-connect

gui: $(DIST_DIR) ## 构建当前平台 GUI
	$(GOENV) $(GO) build $(GOFLAGS) -tags mygo_nowebview -ldflags "$(GUI_LDFLAGS)" -o $(DIST_DIR)/hust-connect-gui ./cmd/hust-connect-gui

tun: $(DIST_DIR) ## 构建当前平台 TUN helper
	$(GOENV) $(GO) build $(GOFLAGS) -ldflags "-s -w" -o $(DIST_DIR)/hust-connect-tun ./cmd/hust-connect-tun

# Linux (default GOARCH=amd64, override via GOARCH=arm64)
linux-cli: $(DIST_DIR) ## 构建 Linux CLI (默认 amd64，可用 GOARCH=arm64 覆盖)
	GOOS=linux GOARCH=$(GOARCH) CGO_ENABLED=0 $(GOENV) $(GO) build $(GOFLAGS) \
		-ldflags "$(CLI_LDFLAGS)" -o $(DIST_DIR)/hust-connect ./cmd/hust-connect

linux-gui: $(DIST_DIR) ## 构建 Linux GUI (默认 amd64，可用 GOARCH=arm64 覆盖)
	GOOS=linux GOARCH=$(GOARCH) CGO_ENABLED=0 $(GOENV) $(GO) build $(GOFLAGS) \
		-tags mygo_nowebview -ldflags "$(GUI_LDFLAGS)" -o $(DIST_DIR)/hust-connect-gui ./cmd/hust-connect-gui

linux-tun: $(DIST_DIR) ## 构建 Linux TUN helper (默认 amd64)
	GOOS=linux GOARCH=$(GOARCH) CGO_ENABLED=0 $(GOENV) $(GO) build $(GOFLAGS) \
		-ldflags "-s -w" -o $(DIST_DIR)/hust-connect-tun ./cmd/hust-connect-tun

linux-all: linux-cli linux-gui linux-tun ## 构建 Linux 全部组件

linux-arm64-cli:
	$(MAKE) linux-cli GOARCH=arm64
linux-arm64-gui:
	$(MAKE) linux-gui GOARCH=arm64
linux-arm64-tun:
	$(MAKE) linux-tun GOARCH=arm64

# Windows (default GOARCH=amd64, override via GOARCH=arm64)
windows-cli: $(DIST_DIR) ## 构建 Windows CLI (默认 amd64，可用 GOARCH=arm64 覆盖)
	GOOS=windows GOARCH=$(GOARCH) CGO_ENABLED=0 $(GOENV) $(GO) build $(GOFLAGS) \
		-ldflags "$(CLI_LDFLAGS)" -o $(DIST_DIR)/hust-connect.exe ./cmd/hust-connect

windows-gui: $(DIST_DIR) ## 构建 Windows GUI (默认 amd64，可用 GOARCH=arm64 覆盖)
	GOOS=windows GOARCH=$(GOARCH) CGO_ENABLED=0 $(GOENV) $(GO) build $(GOFLAGS) \
		-tags mygo_nowebview -ldflags "$(WIN_GUI_LDFLAGS)" -o $(DIST_DIR)/hust-connect-gui.exe ./cmd/hust-connect-gui

windows-tun: $(DIST_DIR) ## 构建 Windows TUN helper (默认 amd64)
	GOOS=windows GOARCH=$(GOARCH) CGO_ENABLED=0 $(GOENV) $(GO) build $(GOFLAGS) \
		-ldflags "$(WIN_GUI_LDFLAGS)" -o $(DIST_DIR)/hust-connect-tun.exe ./cmd/hust-connect-tun

windows-all: windows-cli windows-gui windows-tun ## 构建 Windows 全部组件

windows-arm64-cli:
	$(MAKE) windows-cli GOARCH=arm64
windows-arm64-gui:
	$(MAKE) windows-gui GOARCH=arm64
windows-arm64-tun:
	$(MAKE) windows-tun GOARCH=arm64

# macOS (default DARWIN_ARCH=arm64; requires macOS / cgo)
darwin-cli: $(DIST_DIR) ## 构建 macOS CLI (arm64，需 macOS 环境)
	GOOS=darwin GOARCH=$(DARWIN_ARCH) CGO_ENABLED=1 $(GOENV) $(GO) build $(GOFLAGS) \
		-ldflags "$(CLI_LDFLAGS)" -o $(DIST_DIR)/hust-connect-darwin ./cmd/hust-connect

darwin-gui: $(DIST_DIR) ## 构建 macOS GUI (arm64，需 macOS 环境)
	GOOS=darwin GOARCH=$(DARWIN_ARCH) CGO_ENABLED=1 $(GOENV) $(GO) build $(GOFLAGS) \
		-tags mygo_nowebview -ldflags "$(GUI_LDFLAGS)" -o $(DIST_DIR)/hust-connect-gui-darwin ./cmd/hust-connect-gui

darwin-all: darwin-cli darwin-gui ## 构建 macOS 全部组件

android: $(DIST_DIR) ## 构建 Android arm64 调试版和未签名发布版 APK，可用 ANDROID_ENV 指定环境脚本
	./scripts/build-android.sh all
	cp android/app/build/outputs/apk/debug/app-debug.apk "$(DIST_DIR)/hust-connect-android-arm64-debug.apk"
	cp android/app/build/outputs/apk/release/app-release-unsigned.apk "$(DIST_DIR)/hust-connect-android-arm64-unsigned.apk"

# Release archives via scripts/build-desktop.sh
package-linux: ## 打包 Linux 发布压缩包
	./scripts/build-desktop.sh linux $(GOARCH)

package-windows: ## 打包 Windows 发布压缩包
	./scripts/build-desktop.sh windows $(GOARCH)

package-darwin: ## 打包 macOS 发布压缩包
	./scripts/build-desktop.sh darwin $(DARWIN_ARCH)

# Test & Clean
test-gui: ## 运行 GUI 单元测试
	$(GOENV) $(GO) test -v ./internal/gui/...

test: ## 运行全部 Go 单元测试
	$(GOENV) $(GO) test ./...

clean: ## 清理 dist 目录
	rm -rf $(DIST_DIR)
