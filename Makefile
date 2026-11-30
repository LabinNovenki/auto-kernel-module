DOTNET ?= dotnet
PYTHON ?= python3
HOST_ARCH = $(shell uname -m)
MAC_RID = $(if $(filter arm64,$(HOST_ARCH)),osx-arm64,osx-x64)
RID ?= $(MAC_RID)
OUTPUT = $(CURDIR)/dist/$(RID)
BRIDGE = $(CURDIR)/generated/android/arm64-v8a/akdbg-bridge
BRIDGE_SELF_TEST = $(CURDIR)/generated/android/arm64-v8a/akdbg-bridge-self-test
WORKER_DIR = $(CURDIR)/generated/hybrid/$(RID)
WORKER = $(WORKER_DIR)/kerneldbg-hybrid-worker
WORKER_ARCH = $(if $(filter osx-arm64,$(RID)),arm64,x86_64)
BRIDGE_SOURCES = $(shell find host/native/bridge -type f)

.PHONY: publish bridge bridge-self-test hybrid-worker test contracts clean

publish: bridge hybrid-worker
	$(DOTNET) publish host/kerneldbg.csproj -c Release -r "$(RID)" --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=None -p:BridgeBinary="$(BRIDGE)" -p:HybridWorkerBinary="$(WORKER)" -o "$(OUTPUT)"

bridge: $(BRIDGE)

$(BRIDGE): $(BRIDGE_SOURCES) scripts/build-android-bridge.sh
	./scripts/build-android-bridge.sh "$@"

bridge-self-test: $(BRIDGE_SELF_TEST)

$(BRIDGE_SELF_TEST): $(BRIDGE_SOURCES) scripts/build-android-bridge.sh
	./scripts/build-android-bridge.sh "$@" -DAKDBG_BRIDGE_SELF_TEST

hybrid-worker: $(WORKER)

$(WORKER): host/Tools/hybrid_trace_worker.py host/Tools/requirements-build.txt Makefile
	mkdir -p "$(WORKER_DIR)"
	PYINSTALLER_CONFIG_DIR="$(WORKER_DIR)/cache" "$(PYTHON)" -m PyInstaller --noconfirm --onefile --target-arch "$(WORKER_ARCH)" --collect-binaries capstone --collect-binaries unicorn --hidden-import unicorn.unicorn_py3.arch.arm64 --name kerneldbg-hybrid-worker --distpath "$(WORKER_DIR)" --workpath "$(WORKER_DIR)/build" --specpath "$(WORKER_DIR)" host/Tools/hybrid_trace_worker.py

test:
	$(DOTNET) test host/Tests/KernelDBG.Cli.Tests.csproj

contracts:
	"$(OUTPUT)/kerneldbg" module-check-contracts

clean:
	$(DOTNET) clean host/kerneldbg.csproj
	rm -rf "$(OUTPUT)" "$(BRIDGE)" "$(BRIDGE_SELF_TEST)" "$(WORKER_DIR)"
