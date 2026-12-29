ifeq ($(OS),Windows_NT)
SHELL := bash
else
SHELL := /bin/bash
endif

BUILDDIR ?= $(CURDIR)/build
DESTDIR ?= $(CURDIR)/out
# Gradle overrides this to src/jvmMain/resources/natives
RESOURCEDIR ?= $(CURDIR)/../../src/jvmMain/resources/natives

# nanotime: Linux/Android CLOCK_BOOTTIME; Darwin mach_continuous_time
GO_VERSION := 1.27.5
GO_DIR := $(BUILDDIR)/go-$(GO_VERSION)
GRADLE_USER_HOME ?= $(HOME)/.gradle
PATCHED_GO := GOTOOLCHAIN=local GOROOT="$(GO_DIR)" PATH="$(GO_DIR)/bin:$(PATH)"

export CGO_ENABLED := 1
export GOCACHE ?= $(BUILDDIR)/go-cache

HOST_OS := $(shell uname -s | tr '[:upper:]' '[:lower:]')
HOST_ARCH := $(shell uname -m)
LINUX_ARM64_CC ?= $(if $(filter aarch64 arm64,$(HOST_ARCH)),gcc,aarch64-linux-gnu-gcc)

# Project JNI headers (vpn_jni.h)
JNI_INCLUDES := "-I$(CURDIR)/jni/include"

# JDK JNI headers
JAVA_HOME ?= $(subst \,/,$(shell java -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java\.home = //p'))

ifeq ($(HOST_OS),darwin)
  JDK_JNI_CFLAGS := "-I$(JAVA_HOME)/include" "-I$(JAVA_HOME)/include/darwin"
else ifeq ($(HOST_OS),linux)
  JDK_JNI_CFLAGS := "-I$(JAVA_HOME)/include" "-I$(JAVA_HOME)/include/linux"
else
  JDK_JNI_CFLAGS := "-I$(JAVA_HOME)/include" "-I$(JAVA_HOME)/include/win32"
endif

DESKTOP_CGO_CFLAGS := $(JDK_JNI_CFLAGS) $(JNI_INCLUDES)

# Go's cgo allowlist accepts -framework and rejects -weak_framework.
# The Wi-Fi reader weak-links AppKit so the root daemon does not load it.
DARWIN_CGO_LDFLAGS_ALLOW := ^(-weak_framework|AppKit)$$

# Every build target below only listed $(GO_DIR)/.prepared (the toolchain extraction
# marker) as a prerequisite, so a pre-existing $(DESTDIR)/libwg-*.{dylib,so,dll} left
# over from an earlier checkout (out/ isn't cleaned by git) was never considered stale
# and silently kept being reused, even after Go/cgo sources changed underneath it.
GO_SOURCES := $(shell find $(CURDIR) \( -name '*.go' -o -name '*.c' -o -name '*.m' -o -name '*.h' -o -name 'go.mod' -o -name 'go.sum' \) -not -path '$(BUILDDIR)/*' -not -path '$(DESTDIR)/*')

NDK_GO_ARCH_MAP_x86 := 386
NDK_GO_ARCH_MAP_x86_64 := amd64
NDK_GO_ARCH_MAP_amd64 := amd64
NDK_GO_ARCH_MAP_arm := arm
NDK_GO_ARCH_MAP_arm64 := arm64
NDK_GO_ARCH_MAP_aarch64 := arm64

ifeq ($(HOST_OS),darwin)
PLATFORMS := darwin-amd64 darwin-arm64
else ifeq ($(OS),Windows_NT)

PLATFORMS := windows-amd64
else ifneq ($(filter aarch64 arm64,$(HOST_ARCH)),)
PLATFORMS := linux-arm64
else ifeq ($(ALL_PLATFORMS),1)
# CI publishes the Linux and Windows libraries from this host, so it cross-compiles them.
PLATFORMS := linux-amd64 linux-arm64 windows-amd64
else
PLATFORMS := linux-amd64
endif

.PHONY: default desktop android build_all copy_to_resources clean

default: desktop
desktop: copy_to_resources

# Android NDK provides jni.h via --sysroot
GO_PLATFORM := $(shell uname -s | tr '[:upper:]' '[:lower:]')-$(NDK_GO_ARCH_MAP_$(shell uname -m))
GO_TARBALL := go$(GO_VERSION).$(GO_PLATFORM).tar.gz
GO_HASH_darwin-amd64 := 830cfc7aa9cac957f03908131bee2a0e0e5d5b22f1596e2b5dcdd8740e1ee597
GO_HASH_darwin-arm64 := fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0
GO_HASH_linux-amd64 := 174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
GO_HASH_linux-arm64 := 6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb

android: $(DESTDIR)/libam-go.so

$(GRADLE_USER_HOME)/caches/golang/$(GO_TARBALL):
	mkdir -p "$(dir $@)"
	flock "$@.lock" -c ' \
	[ -f "$@" ] && exit 0; \
	curl -o "$@.tmp" "https://dl.google.com/go/$(GO_TARBALL)" && \
	got=$$( (sha256sum "$@.tmp" 2>/dev/null || shasum -a 256 "$@.tmp") | cut -d" " -f1) && \
	{ [ -n "$$got" ] && [ "$$got" = "$(GO_HASH_$(GO_PLATFORM))" ] || { echo "$(GO_TARBALL): checksum \"$$got\" does not match \"$(GO_HASH_$(GO_PLATFORM))\"" >&2; rm -f "$@.tmp"; exit 1; }; } && \
	mv "$@.tmp" "$@"'

$(GO_DIR)/.prepared: $(GRADLE_USER_HOME)/caches/golang/$(GO_TARBALL) \
		$(CURDIR)/goruntime-boottime-over-monotonic.diff \
		$(CURDIR)/goruntime-darwin-continuous-time.diff
	mkdir -p "$(dir $@)"
	SHELL=/bin/bash flock "$@.lock" -c ' \
	[ -f "$@" ] && exit 0; \
	tar -C "$(dir $@)" --strip-components=1 -xzf "$<" && \
	patch -p1 -N -d "$(dir $@)" < "$(CURDIR)/goruntime-boottime-over-monotonic.diff" && \
	patch -p1 -N -d "$(dir $@)" < "$(CURDIR)/goruntime-darwin-continuous-time.diff" && \
	find "$(dir $@)pkg" -mindepth 1 -maxdepth 1 -type d -name "linux_*" -exec rm -rf {} +; \
	touch "$@"'

$(DESTDIR)/libam-go.so: $(GO_DIR)/.prepared $(GO_SOURCES)
	@mkdir -p "$(DESTDIR)"
	@test -n "$(ANDROID_ARCH_NAME)" || (echo "ANDROID_ARCH_NAME required"; exit 1)
	@test -n "$(ANDROID_PACKAGE_NAME)" || (echo "ANDROID_PACKAGE_NAME required"; exit 1)
	@test -n "$(TARGET)" || (echo "TARGET required"; exit 1)
	@test -n "$(SYSROOT)" || (echo "SYSROOT required"; exit 1)
	$(eval CLANG_FLAGS := --target=$(TARGET) --sysroot=$(SYSROOT))
	$(PATCHED_GO) \
	CGO_CFLAGS="$(CLANG_FLAGS) $(subst -mthumb,-marm,$(CFLAGS)) $(JNI_INCLUDES)" \
	CGO_LDFLAGS="$(CLANG_FLAGS) $(LDFLAGS) -Wl,-soname=libam-go.so -llog -landroid" \
	CGO_ENABLED=1 \
	GOOS=android \
	GOARCH="$(NDK_GO_ARCH_MAP_$(ANDROID_ARCH_NAME))" \
	go build -tags 'android,notest,cgo' \
		-ldflags="-buildid=" \
		-trimpath -buildvcs=false \
		-o "$@" -buildmode=c-shared .


$(DESTDIR)/libwg-linux-amd64.so: $(GO_DIR)/.prepared $(GO_SOURCES)
	@mkdir -p "$(DESTDIR)"
	@test -f "$(JAVA_HOME)/include/jni.h" || (echo "jni.h not found; JAVA_HOME=$(JAVA_HOME)"; exit 1)
	@test -f "$(JAVA_HOME)/include/linux/jni_md.h" || (echo "linux/jni_md.h not found"; exit 1)
	$(PATCHED_GO) \
	CGO_ENABLED=1 CGO_CFLAGS='$(DESKTOP_CGO_CFLAGS)' \
	GOOS=linux GOARCH=amd64 \
	go build -tags 'notest,cgo' -ldflags="-buildid=" -trimpath -buildvcs=false \
		-o "$@" -buildmode=c-shared .

$(DESTDIR)/libwg-linux-arm64.so: $(GO_DIR)/.prepared $(GO_SOURCES)
	@mkdir -p "$(DESTDIR)"
	@test -f "$(JAVA_HOME)/include/jni.h" || (echo "jni.h not found; JAVA_HOME=$(JAVA_HOME)"; exit 1)
	@test -f "$(JAVA_HOME)/include/linux/jni_md.h" || (echo "linux/jni_md.h not found"; exit 1)
	$(PATCHED_GO) \
	CGO_ENABLED=1 CGO_CFLAGS='$(DESKTOP_CGO_CFLAGS)' \
	GOOS=linux GOARCH=arm64 CC=$(LINUX_ARM64_CC) \
	go build -tags 'notest,cgo' -ldflags="-buildid=" -trimpath -buildvcs=false \
		-o "$@" -buildmode=c-shared .

# -Wl,--export-all-symbols required for Windows to fix UnsatisfiedLinkError
ifeq ($(OS),Windows_NT)
$(DESTDIR)/libwg-windows-amd64.dll: $(GO_SOURCES)
	@mkdir -p "$(DESTDIR)"
	CGO_ENABLED=1 CGO_CFLAGS='$(DESKTOP_CGO_CFLAGS)' \
	CGO_LDFLAGS="-Wl,--export-all-symbols" \
	GOOS=windows GOARCH=amd64 \
	CC=gcc CXX=g++ \
	go build -tags 'notest,cgo' -ldflags="-buildid=" -trimpath -buildvcs=false \
		-o "$@" -buildmode=c-shared .
else
$(DESTDIR)/libwg-windows-amd64.dll: $(GO_DIR)/.prepared $(GO_SOURCES)
	@mkdir -p "$(DESTDIR)"
	$(PATCHED_GO) \
	CGO_ENABLED=1 CGO_CFLAGS='$(DESKTOP_CGO_CFLAGS)' \
	CGO_LDFLAGS="-Wl,--export-all-symbols" \
	GOOS=windows GOARCH=amd64 \
	CC=x86_64-w64-mingw32-gcc CXX=x86_64-w64-mingw32-g++ \
	go build -tags 'notest,cgo' -ldflags="-buildid=" -trimpath -buildvcs=false \
		-o "$@" -buildmode=c-shared .
endif

$(DESTDIR)/libwg-darwin-amd64.dylib: $(GO_DIR)/.prepared $(GO_SOURCES)
	@mkdir -p "$(DESTDIR)"
	$(PATCHED_GO) \
	CGO_ENABLED=1 CGO_CFLAGS='$(DESKTOP_CGO_CFLAGS)' \
	CGO_LDFLAGS_ALLOW='$(DARWIN_CGO_LDFLAGS_ALLOW)' \
	GOOS=darwin GOARCH=amd64 \
	go build -tags 'notest,cgo' -ldflags="-buildid=" -trimpath -buildvcs=false \
		-o "$@" -buildmode=c-shared .

$(DESTDIR)/libwg-darwin-arm64.dylib: $(GO_DIR)/.prepared $(GO_SOURCES)
	@mkdir -p "$(DESTDIR)"
	$(PATCHED_GO) \
	CGO_ENABLED=1 CGO_CFLAGS='$(DESKTOP_CGO_CFLAGS)' \
	CGO_LDFLAGS_ALLOW='$(DARWIN_CGO_LDFLAGS_ALLOW)' \
	GOOS=darwin GOARCH=arm64 \
	go build -tags 'notest,cgo' -ldflags="-buildid=" -trimpath -buildvcs=false \
		-o "$@" -buildmode=c-shared .

build_all: \
	$(foreach plat,$(PLATFORMS),$(DESTDIR)/libwg-$(plat).$(if $(findstring windows,$(plat)),dll,$(if $(findstring darwin,$(plat)),dylib,so)))


copy_to_resources: build_all
	@for plat in $(PLATFORMS); do \
		os=`echo "$$plat" | cut -d- -f1`; \
		arch=`echo "$$plat" | cut -d- -f2`; \
		subdir=; \
		if [ "$$os" = "linux" ] && [ "$$arch" = "amd64" ]; then subdir=linux-x64; fi; \
		if [ "$$os" = "linux" ] && [ "$$arch" = "arm64" ]; then subdir=linux-aarch64; fi; \
		if [ "$$os" = "windows" ] && [ "$$arch" = "amd64" ]; then subdir=win32-x64; fi; \
		if [ "$$os" = "darwin" ] && [ "$$arch" = "amd64" ]; then subdir=darwin-x64; fi; \
		if [ "$$os" = "darwin" ] && [ "$$arch" = "arm64" ]; then subdir=darwin-aarch64; fi; \
		libext=so; \
		filename="libwg.so"; \
		if [ "$$os" = "windows" ]; then \
			libext=dll; \
			filename="wg.dll"; \
		elif [ "$$os" = "darwin" ]; then \
			libext=dylib; \
			filename="libwg.dylib"; \
		fi; \
		dest_dir="$(RESOURCEDIR)/$$subdir"; \
		mkdir -p "$$dest_dir"; \
		cp "$(DESTDIR)/libwg-$$plat.$$libext" "$$dest_dir/$$filename"; \
		echo "Copied $$plat -> $$dest_dir/$$filename"; \
	done

clean:
	rm -rf "$(BUILDDIR)" "$(DESTDIR)"

.DELETE_ON_ERROR: