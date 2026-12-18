# Image URL to use all building/pushing image targets
REGISTRY ?= ghcr.io/hyperspike
IMG_CONTROLLER ?= $(REGISTRY)/valkey-operator:$(VERSION)
IMG_SIDECAR ?= $(REGISTRY)/valkey-sidecar:$(VERSION)
IMG_VALKEY ?= $(REGISTRY)/valkey:$(VALKEY_VERSION)
# The delve debug image (make docker-build-debug) is for local clusters only.
IMG_DEBUG ?= valkey-operator-debug:$(VERSION)
# ENVTEST_K8S_VERSION refers to the version of kubebuilder assets to be downloaded by envtest binary.

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

GO := $(shell which go)
MINIKUBE := $(shell which minikube)
KUBECTL := $(shell which kubectl)
VERSION ?= $(shell  if [ ! -z $$(git tag --points-at HEAD) ] ; then git tag --points-at HEAD|cat ; else  git rev-parse --short HEAD|cat; fi )
DATE ?= $(shell date -u  +'%Y%m%d')
SHA ?= $(shell git rev-parse --short HEAD)
PKG ?= hyperspike.io/valkey-operator
GOOS ?= linux
GOARCH ?= amd64

# CONTAINER_TOOL defines the container tool to be used for building images.
# Be aware that the target commands are only tested with Docker which is
# scaffolded by default. However, you might want to replace it to use other
# tools. (i.e. podman)
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

K8S_VERSION ?= 1.37.3
# envtest assets lag upstream patch releases; keep this on the newest published minor.
ENVTEST_K8S_VERSION ?= 1.37.0
CILIUM_VERSION ?= 1.20.5
CERTMANAGER_VERSION ?= v1.21.3
VALKEY_VERSION ?= 9.2.1
DELVE_VERSION ?= v1.27.2
PROMETHEUS_VERSION ?= v3.17.0

V ?= 0
ifeq ($(V), 1)
	Q =
	VV = -v
else
	Q = @
	VV =
endif

.PHONY: all
all: build

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	$Q$(CONTROLLER_GEN) rbac:roleName=manager-role crd webhook paths="./..." output:crd:artifacts:config=config/crd/bases
	$QGOOS= GOARCH= $(GO) run ./hack/namespaced-rbac < config/rbac/role.yaml > config/namespaced/rbac/role.yaml.tmp && mv config/namespaced/rbac/role.yaml.tmp config/namespaced/rbac/role.yaml

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	$Q$(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="./..."

.PHONY: e2e-global
e2e-global: ## Run the global Valkey e2e on minikube profiles vk-east and vk-west (Cilium ClusterMesh); NORTH=vk-north adds a third cluster and the Spread test. KEEP=1 keeps the clusters.
	$QK8S_VERSION=$(K8S_VERSION) CILIUM_VERSION=$(CILIUM_VERSION) hack/global-e2e.sh all

.PHONY: docs-diagrams
docs-diagrams: ## Regenerate docs/img/*.drawio and their PNGs (needs the draw.io desktop app, or DRAWIO=<path>).
	$Qpython3 hack/diagrams/generate.py

.PHONY: fmt
fmt: ## Run go fmt against code.
	$Q$(GO) fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	$Q$(GO) vet -tags integration $(VV) ./...

.PHONY: test
test: manifests generate fmt vet envtest ## Run tests.
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)" go test -race -tags integration $$(go list ./... | grep -v /e2e) -coverprofile cover.out

# The e2e suite deploys the operator to the current kube context and scales a
# cluster up and down, checking no key is lost. E2E_CLUSTER_TYPE=kind|minikube|none
# picks how images reach the cluster (KIND_CLUSTER / MINIKUBE_PROFILE name it),
# E2E_GOARCH sets the image architecture, E2E_SKIP_BUILD reuses existing images
# (E2E_OPERATOR_IMAGE / E2E_SIDECAR_IMAGE / E2E_VALKEY_IMAGE), E2E_SKIP_VALKEY_BUILD
# reuses only the Valkey image, E2E_KEEP skips cleanup.
# E2E_LABEL_FILTER runs a subset: "pr" is the tier CI runs on every pull request,
# in three shards ("pr && shard1", ...) that each run on a cluster of their own.
E2E_LABEL_FILTER ?=
.PHONY: test-e2e
test-e2e: ## Run the e2e scaling suite against the current kube context.
	go test ./test/e2e/ -v -ginkgo.v -timeout 80m $(if $(E2E_LABEL_FILTER),-ginkgo.label-filter='$(E2E_LABEL_FILTER)')

.PHONY: e2e-local e2e-local-up e2e-local-down
e2e-local: ## Run the e2e suite on minikube profile vk-validate (PROFILE), starting it if needed; E2E_FOCUS picks tests by name. The current context is left alone.
	$QK8S_VERSION=$(K8S_VERSION) E2E_LABEL_FILTER='$(E2E_LABEL_FILTER)' hack/e2e-local.sh run

e2e-local-up: ## Start minikube profile vk-validate (PROFILE) for the e2e suite.
	$QK8S_VERSION=$(K8S_VERSION) hack/e2e-local.sh up

e2e-local-down: ## Delete minikube profile vk-validate (PROFILE).
	$Qhack/e2e-local.sh down

.PHONY: lint
lint: golangci-lint lint-api ## Run golangci-lint linter, and kube-api-linter on api/
	$Q$(GOLANGCI_LINT) run

.PHONY: lint-api
lint-api: kube-api-linter ## Check api/ against the Kubernetes API conventions with kube-api-linter.
	$Q$(KUBE_API_LINTER) run -c .golangci-api.yml ./api/...

.PHONY: govulncheck
govulncheck: govulncheck-bin ## Check the code and its dependencies for known vulnerabilities it can reach.
	$Q$(GOVULNCHECK) ./...

.PHONY: test-alerts
test-alerts: ## Check and unit-test the operator's Prometheus alerts with promtool (in a container).
	$Qmkdir -p $(LOCALBIN)/alerts && cp config/prometheus/rules_test.yaml $(LOCALBIN)/alerts/
	$Qsed -n '/^  groups:/,$$p' config/prometheus/rules.yaml | sed 's/^  //' > $(LOCALBIN)/alerts/rules.generated.yaml
	$Q$(CONTAINER_TOOL) run --rm -v $(LOCALBIN)/alerts:/alerts:ro -w /alerts --entrypoint sh prom/prometheus:$(PROMETHEUS_VERSION) \
		-c 'promtool check rules rules.generated.yaml && promtool test rules rules_test.yaml'

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	$Q$(GOLANGCI_LINT) run --fix

.PHONY: gosec
gosec: gosec-bin ## Run gosec scanner
	$Q$(GOSEC) ./...

##@ Build

manager: manifests generate fmt vet ## Build manager binary.
	$QCGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) build $(VV) \
		-trimpath \
		-gcflags all="-N -l -trimpath=/src -trimpath=$(PWD)" \
		-asmflags all="-trimpath=/src -trimpath=$(PWD)" \
		-ldflags "-s -w -X main.BuildDate=$(DATE) -X main.Version=$(VERSION) -X main.Commit=$(SHA) \
			-X $(PKG)/cfg.DefaultSidecarImage=$(IMG_SIDECAR) -X $(PKG)/cfg.DefaultValkeyImage=$(IMG_VALKEY)" \
		-installsuffix cgo \
		-o $@ ./cmd/manager/

sidecar: manifests generate fmt vet ## Build sidecar binary.
	$QCGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) build $(VV) \
		-trimpath \
		-gcflags all="-N -l -trimpath=/src -trimpath=$(PWD)" \
		-asmflags all="-trimpath=/src -trimpath=$(PWD)" \
		-ldflags "-s -w -X main.BuildDate=$(DATE) -X main.Version=$(VERSION) -X main.Commit=$(SHA) \
			-X $(PKG)/cfg.DefaultSidecarImage=$(IMG_SIDECAR) -X $(PKG)/cfg.DefaultValkeyImage=$(IMG_VALKEY)" \
		-installsuffix cgo \
		-o $@ ./cmd/sidecar/

build: manager sidecar ## Build manager and sidecar binaries.

.PHONY: run
run: manifests generate fmt vet ## Run a controller from your host.
	go run ./cmd/manager/main.go

# If you wish to build the manager image targeting other platforms you can use the --platform flag.
# (i.e. docker build --platform linux/arm64). However, you must enable docker buildKit for it.
# More info: https://docs.docker.com/develop/develop-images/build_enhancements/
.PHONY: docker-build docker-build-manager docker-build-sidecar docker-build-valkey
docker-build-manager: manager ## Build docker image with the manager.
	$(CONTAINER_TOOL) build -t ${IMG_CONTROLLER} -f Dockerfile.controller .

docker-build-sidecar: sidecar ## Build docker image with the sidecar binary.
	$(CONTAINER_TOOL) build -t ${IMG_SIDECAR} -f Dockerfile.sidecar .

docker-build-valkey: ## Build docker image with the valkey binary.
	$(CONTAINER_TOOL) build -t ${IMG_VALKEY} --build-arg VALKEY_VERSION=$(VALKEY_VERSION) -f Dockerfile.valkey .

docker-build: docker-build-manager docker-build-sidecar docker-build-valkey ## Build docker image with the manager, sidecar and valkey binaries.

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	$(CONTAINER_TOOL) push ${IMG_CONTROLLER}
	$(CONTAINER_TOOL) push ${IMG_SIDECAR}
	$(CONTAINER_TOOL) push ${IMG_VALKEY}

# PLATFORMS defines the target platforms for the manager image be built to provide support to multiple
# architectures. (i.e. make docker-buildx IMG=myregistry/mypoperator:0.0.1). To use this option you need to:
# - be able to use docker buildx. More info: https://docs.docker.com/build/buildx/
# - have enabled BuildKit. More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# - be able to push the image to your registry (i.e. if you do not set a valid value via IMG=<myregistry/image:<tag>> then the export will fail)
# To adequately provide solutions that are compatible with multiple platforms, you should consider using this option.
PLATFORMS ?= linux/arm64,linux/amd64,linux/s390x,linux/ppc64le
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the manager for cross-platform support
	# copy existing Dockerfile and insert --platform=${BUILDPLATFORM} into Dockerfile.cross, and preserve the original Dockerfile
	sed -e '1 s/\(^FROM\)/FROM --platform=\$$\{BUILDPLATFORM\}/; t' -e ' 1,// s//FROM --platform=\$$\{BUILDPLATFORM\}/' Dockerfile.controller > Dockerfile.controller.cross
	- $(CONTAINER_TOOL) buildx create --name valkey-operator-builder
	$(CONTAINER_TOOL) buildx use valkey-operator-builder
	- $(CONTAINER_TOOL) buildx build --push --platform=$(PLATFORMS) --tag ${IMG_CONTROLLER} -f Dockerfile.controller.cross .
	- $(CONTAINER_TOOL) buildx rm valkey-operator-builder
	rm Dockerfile.controller.cross

.PHONY: build-installer
build-installer: manifests generate kustomize ## Generate a consolidated YAML with CRDs and deployment.
	$Qmkdir -p dist
	$Qcd config/manager && $(KUSTOMIZE) edit set image controller=${IMG_CONTROLLER}
	$Q$(KUSTOMIZE) build config/default > dist/install.yaml

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) apply -f -

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(KUSTOMIZE) build config/crd | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

.PHONY: deploy
deploy: manifests kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	cd config/manager && $(KUSTOMIZE) edit set image controller=${IMG_CONTROLLER}
	$(KUSTOMIZE) build config/default | $(KUBECTL) apply -f -

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	$(KUSTOMIZE) build config/default | $(KUBECTL) delete --ignore-not-found=$(ignore-not-found) -f -

##@ Debug

# The debug targets run the manager under delve, see docs/debugging.md.
# On Apple silicon set GOARCH=arm64 to match the cluster's nodes.
MINIKUBE_PROFILE ?= north

manager-debug: manifests generate fmt vet ## Build the manager with optimizations off and symbols kept, for delve.
	$QCGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) build $(VV) \
		-gcflags all="-N -l" \
		-ldflags "-X main.BuildDate=$(DATE) -X main.Version=$(VERSION) -X main.Commit=$(SHA) \
			-X $(PKG)/cfg.DefaultSidecarImage=$(IMG_SIDECAR) -X $(PKG)/cfg.DefaultValkeyImage=$(IMG_VALKEY)" \
		-o $@ ./cmd/manager/

.PHONY: docker-build-debug
docker-build-debug: manager-debug ## Build the delve debug image (IMG_DEBUG).
	$(CONTAINER_TOOL) build --platform linux/$(GOARCH) -t $(IMG_DEBUG) --build-arg DELVE_VERSION=$(DELVE_VERSION) -f Dockerfile.debug .

.PHONY: minikube-load-debug
minikube-load-debug: docker-build-debug ## Build the debug image and load it into minikube profile MINIKUBE_PROFILE.
	$Qminikube -p $(MINIKUBE_PROFILE) image load $(IMG_DEBUG)

.PHONY: deploy-debug
deploy-debug: manifests kustomize ## Deploy the manager under delve, using IMG_DEBUG. The cluster must already have the image (see minikube-load-debug).
	$(KUSTOMIZE) build config/debug | sed 's|image: controller-debug:latest|image: $(IMG_DEBUG)|' | $(KUBECTL) apply -f -

.PHONY: debug-port-forward
debug-port-forward: ## Forward localhost:2345 to the manager's delve server.
	$(KUBECTL) -n valkey-operator-system port-forward deploy/valkey-operator-controller-manager 2345:2345

##@ Quickstart

.PHONY: minikube
minikube: ## Spool up a local minikube cluster for development
	$QK8S_VERSION=$(K8S_VERSION) \
		CILIUM_VERSION=$(CILIUM_VERSION) \
		CERTMANAGER_VERSION=$(CERTMANAGER_VERSION) \
		TLS=$(TLS) \
		PROMETHEUS=$(PROMETHEUS) \
		hack/minikube.sh

.PHONY: quickstart install-operator install-cr
quickstart: minikube install-operator install-cr ## Install the operator into the minikube cluster and deploy the sample CR use the TLS and PROMETHEUS variables to enable those features

install-operator: ## Install the operator into the minikube cluster
	$QLATEST=$(shell curl -s https://api.github.com/repos/hyperspike/valkey-operator/releases/latest | jq -Mr .tag_name) \
		&& curl -sL https://github.com/hyperspike/valkey-operator/releases/download/$$LATEST/install.yaml | kubectl apply -f -
install-cr: ## Install the sample CR into the minikube cluster
	$Q(if [ ! -z $$TLS ] ; then TLS_VALUE=true ; else TLS_VALUE=false ; fi ; if [ ! -z $$PROMETHEUS ] ; then PROMETHEUS_VALUE=true ; else PROMETHEUS_VALUE=false ; fi ;  sed -e "s/@TLS@/$$TLS_VALUE/" -e "s/@PROMETHEUS@/$$PROMETHEUS_VALUE/" valkey.yml.tpl | $(KUBECTL) apply -f - )

minikube-delete: ## Delete the minikube cluster
	$Qminikube delete -p north

.PHONY: minikube-mesh minikube-mesh-delete
minikube-mesh: ## Spool up two kube-proxy-less minikube clusters (vk-east, vk-west) joined by Cilium ClusterMesh with the MCS API
	$QK8S_VERSION=$(K8S_VERSION) CILIUM_VERSION=$(CILIUM_VERSION) hack/minikube.sh mesh

minikube-mesh-delete: ## Delete the ClusterMesh minikube clusters
	$Qminikube delete -p vk-east; minikube delete -p vk-west

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p $(LOCALBIN)

## Tool Binaries
KUSTOMIZE ?= $(LOCALBIN)/kustomize-$(KUSTOMIZE_VERSION)
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen-$(CONTROLLER_TOOLS_VERSION)
ENVTEST ?= $(LOCALBIN)/setup-envtest-$(ENVTEST_VERSION)
GOLANGCI_LINT ?= $(LOCALBIN)/golangci-lint-$(GOLANGCI_LINT_VERSION)
KUBE_API_LINTER ?= $(LOCALBIN)/golangci-lint-kube-api-linter
GOVULNCHECK ?= $(LOCALBIN)/govulncheck-$(GOVULNCHECK_VERSION)
HELMIFY ?= $(LOCALBIN)/helmify-$(HELMIFY_VERSION)
HELM ?= $(LOCALBIN)/helm-$(HELM_VERSION)
GOSEC ?= $(LOCALBIN)/gosec-$(GOSEC_VERSION)
OPERATOR_SDK ?= $(LOCALBIN)/operator-sdk-$(OPERATOR_SDK_VERSION)

## Tool Versions
KUSTOMIZE_VERSION ?= v5.8.2
CONTROLLER_TOOLS_VERSION ?= v0.23.0
ENVTEST_VERSION ?= release-0.25
GOLANGCI_LINT_VERSION ?= v2.15.0
HELMIFY_VERSION ?= v0.4.20
HELM_VERSION ?= v3.22.1
GOSEC_VERSION ?= v2.30.0
GOVULNCHECK_VERSION ?= v1.11.0
OPERATOR_SDK_VERSION ?= v1.42.3
# From the release's checksums.txt; update them with OPERATOR_SDK_VERSION.
OPERATOR_SDK_SHA256_linux_amd64 := 887a3bb0d63ccc4ca47a522d0c8ffac56d9d5246f6a2bd886b4ed23eb2e2672f
OPERATOR_SDK_SHA256_linux_arm64 := 6db93cd821b429f0bb514cea4bbb5553827d273fc8aa211f13e14798599d31cd
OPERATOR_SDK_SHA256_darwin_amd64 := 7cb0f24bb63b6383a117291ee4c808953c5dd789d5877da98051aa68b41f40ac
OPERATOR_SDK_SHA256_darwin_arm64 := 098ae8b9dbe7dfd557e8e7ed0f1996736922dd4b984621df2aa033f225cae161

helm-gen: manifests kustomize helmify ## Generate Helm chart from Kustomize manifests
	$Qcd config/manager && $(KUSTOMIZE) edit set image controller=${IMG_CONTROLLER}
	$Q$(KUSTOMIZE) build config/default | $(HELMIFY) -crd-dir valkey-operator
	@# Some helmify versions drop the quotes around the downward API label keys;
	@# re-add them only when missing (the old unconditional sed doubled them, #446).
	$Qsed -E "s@labels\[(app\.kubernetes\.io/(name|instance))\]@labels['\1']@" valkey-operator/templates/deployment.yaml > valkey-operator/templates/deployment.yaml.tmp && mv valkey-operator/templates/deployment.yaml.tmp valkey-operator/templates/deployment.yaml
	$Qif grep -n "''" valkey-operator/templates/deployment.yaml; then echo "helm-gen: doubled quotes in deployment.yaml"; exit 1; fi
	$Qawk '/serviceAccountName:/{print "      {{- with .Values.controllerManager.imagePullSecrets }}";print "      imagePullSecrets:";print "        {{- toYaml . | nindent 8 }}";print "      {{- end }}"}{print}' valkey-operator/templates/deployment.yaml > valkey-operator/templates/deployment.yaml.tmp && mv valkey-operator/templates/deployment.yaml.tmp valkey-operator/templates/deployment.yaml

	@# What helmify can't express: the namespace-scoped mode and monitoring
	@# (see hack/chart/values.yaml).
	$Qhack/chart/extend.sh valkey-operator

# Set HELM_SIGN_KEY (the key's name, email or ID), HELM_KEYRING (a binary
# secret keyring: `gpg --dearmor` an armored secret key export) and
# HELM_PASSPHRASE_FILE to sign the chart: helm package then writes the .prov
# next to the .tgz.
HELM_SIGN_KEY ?=
HELM_KEYRING ?=
HELM_PASSPHRASE_FILE ?=
HELM_SIGN_FLAGS = $(if $(HELM_SIGN_KEY),--sign --key '$(HELM_SIGN_KEY)' --keyring '$(HELM_KEYRING)' $(if $(HELM_PASSPHRASE_FILE),--passphrase-file '$(HELM_PASSPHRASE_FILE)'))

# CHART_VERSION is the chart's semver version, the same as the OLM bundle's:
# a release tag without its leading v. The chart's appVersion is the tag, the
# image it runs. CHART_REPO is the OCI repository it's pushed to, kept apart
# from the images so a chart tag can't collide with an image tag.
CHART_VERSION ?= $(BUNDLE_VERSION)
CHART_PACKAGE = valkey-operator-$(CHART_VERSION).tgz
CHART_REPO ?= oci://$(REGISTRY)/charts

helm-package: helm-gen helm ## Package Helm chart (signed when HELM_SIGN_KEY is set)
	$Qrm -f $(CHART_PACKAGE) $(CHART_PACKAGE).prov
	$Q$(HELM) package valkey-operator --app-version $(VERSION) --version $(CHART_VERSION) $(HELM_SIGN_FLAGS)

# The push runs from the recipe, not as a prerequisite, so make -j can't start
# it before the chart is packaged.
helm-publish: helm-package ## Package and publish Helm chart
	$Q$(MAKE) helm-push

HELM_VERIFY_KEYS ?= KEYS

helm-push: helm ## Push the packaged chart, with its .prov when there is one (run helm-package first)
	$Qtest -f $(CHART_PACKAGE) || { echo "$(CHART_PACKAGE) not found: run make helm-package"; exit 1; }
	$Q$(HELM) push $(CHART_PACKAGE) $(CHART_REPO)

helm-verify: helm ## Verify the packaged chart's .prov against the armored public key(s) in HELM_VERIFY_KEYS
	$Qk=$$(mktemp) && trap 'rm -f "$$k"' EXIT && gpg --dearmor < $(HELM_VERIFY_KEYS) > "$$k" && \
		$(HELM) verify $(CHART_PACKAGE) --keyring "$$k"

# The classic (non-OCI) Helm repository: index.yaml is served from GitHub
# Pages (the gh-pages branch) and points at the chart attached to the release.
HELM_REPO_URL ?= https://github.com/hyperspike/valkey-operator/releases/download/$(VERSION)
HELM_INDEX_DIR ?= gh-pages

helm-index: helm ## Merge the packaged chart into $(HELM_INDEX_DIR)/index.yaml (run helm-package first)
	$Qtest -f $(CHART_PACKAGE) || { echo "$(CHART_PACKAGE) not found: run make helm-package"; exit 1; }
	$Qrm -rf .helm-index && mkdir -p .helm-index $(HELM_INDEX_DIR)
	$Qcp $(CHART_PACKAGE) .helm-index/
	$Q$(HELM) repo index .helm-index --url $(HELM_REPO_URL) --merge $(HELM_INDEX_DIR)/index.yaml
	$Qcp .helm-index/index.yaml $(HELM_INDEX_DIR)/index.yaml
	$Qrm -rf .helm-index

##@ OLM Bundle

# OLM needs a semver bundle version: a release tag without its leading v, or
# 0.0.0-g<sha> for an untagged commit. The g keeps an all-digit sha with a
# leading zero from making an invalid semver pre-release.
BUNDLE_VERSION ?= $(if $(filter v%,$(VERSION)),$(patsubst v%,%,$(VERSION)),0.0.0-g$(SHA))
BUNDLE_CHANNELS ?= alpha
BUNDLE_DEFAULT_CHANNEL ?= alpha
BUNDLE_IMG ?= $(REGISTRY)/valkey-operator-bundle:$(VERSION)
BUNDLE_GEN_FLAGS ?= -q --overwrite --version $(BUNDLE_VERSION) \
	--channels=$(BUNDLE_CHANNELS) --default-channel=$(BUNDLE_DEFAULT_CHANNEL)
# USE_IMAGE_DIGESTS=true pins the bundle's images by digest instead of tag.
USE_IMAGE_DIGESTS ?= false
ifeq ($(USE_IMAGE_DIGESTS), true)
	BUNDLE_GEN_FLAGS += --use-image-digests
endif

.PHONY: bundle bundle-build bundle-push bundle-run
# The controller image and the upgrade skipRange are set in a throwaway overlay
# on config/manifests, so make bundle leaves the tracked kustomizations alone.
# The skipRange lets each release replace every earlier one in the channel.
BUNDLE_OVERLAY := .bundle-overlay
BUNDLE_CSV := bundle/manifests/valkey-operator.clusterserviceversion.yaml

bundle: manifests kustomize operator-sdk ## Generate the OLM bundle in bundle/ and validate it.
	$Qrm -rf $(BUNDLE_OVERLAY) && mkdir -p $(BUNDLE_OVERLAY)
	$Qprintf '%s\n' \
		'resources:' \
		'- ../config/manifests' \
		'patches:' \
		'- target:' \
		'    kind: ClusterServiceVersion' \
		'  patch: |-' \
		'    - op: add' \
		'      path: /metadata/annotations/olm.skipRange' \
		"      value: '<$(BUNDLE_VERSION)'" \
		'- target:' \
		'    kind: Deployment' \
		'    name: controller-manager' \
		'  patch: |-' \
		'    - op: replace' \
		'      path: /spec/template/spec/containers/0/image' \
		'      value: $(IMG_CONTROLLER)' > $(BUNDLE_OVERLAY)/kustomization.yaml
	$Q$(KUSTOMIZE) build $(BUNDLE_OVERLAY) | $(OPERATOR_SDK) generate bundle $(BUNDLE_GEN_FLAGS)
	$Qrm -rf $(BUNDLE_OVERLAY)
	@# containerImage mirrors the deployment's image, which is a digest
	@# reference when USE_IMAGE_DIGESTS=true.
	$Qimg=$$(sed -n 's/^[[:space:]-]*image: *//p' $(BUNDLE_CSV) | head -n1) ;\
		[ -n "$$img" ] || { echo "no image in $(BUNDLE_CSV)" >&2 ; exit 1 ; } ;\
		sed -e "s|containerImage: .*|containerImage: $$img|" $(BUNDLE_CSV) > bundle/csv.tmp \
		&& mv bundle/csv.tmp $(BUNDLE_CSV)
	$Q$(OPERATOR_SDK) bundle validate ./bundle --select-optional suite=operatorframework

bundle-build: ## Build the bundle image (run make bundle first).
	$(CONTAINER_TOOL) build -f bundle.Dockerfile -t $(BUNDLE_IMG) .

bundle-push: ## Push the bundle image.
	$(CONTAINER_TOOL) push $(BUNDLE_IMG)

bundle-run: operator-sdk ## Install the pushed bundle image into the current cluster through OLM.
	$(OPERATOR_SDK) run bundle $(BUNDLE_IMG) --namespace valkey-operator-system

.PHONY: tunnel registry-proxy prometheus-proxy
tunnel: ## turn on minikube's tunnel to test ingress and get UI access
	$Q$(MINIKUBE) tunnel -p north

registry-proxy: ## turn on a port to push locally built containers into the cluster
	$Q$(KUBECTL) port-forward --namespace kube-system service/registry 5000:80
prometheus-proxy: ## turn on a port to validate prometheus metrics
	$Q$(KUBECTL) port-forward --namespace default svc/prometheus 9090:9090

.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN)
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))

.PHONY: helmify
helmify: $(HELMIFY) ## Download helmify locally if necessary.
$(HELMIFY): $(LOCALBIN)
	$(call go-install-tool,$(HELMIFY),github.com/arttor/helmify/cmd/helmify,$(HELMIFY_VERSION))

.PHONY: helm
helm: $(HELM) ## Download helm locally if necessary.
$(HELM): $(LOCALBIN)
	$(call go-install-tool,$(HELM),helm.sh/helm/v3/cmd/helm,$(HELM_VERSION))

.PHONY: gosec-bin
gosec-bin: $(GOSEC) ## Download gosec locally if necessary.
$(GOSEC): $(LOCALBIN)
	$(call go-install-tool,$(GOSEC),github.com/securego/gosec/v2/cmd/gosec,${GOSEC_VERSION})

.PHONY: operator-sdk
operator-sdk: $(OPERATOR_SDK) ## Download operator-sdk locally if necessary.
$(OPERATOR_SDK): $(LOCALBIN)
	@{ \
	set -e ;\
	echo "Downloading operator-sdk $(OPERATOR_SDK_VERSION)" ;\
	os=$$(go env GOOS) ; arch=$$(go env GOARCH) ;\
	case "$${os}_$${arch}" in \
		linux_amd64) sum=$(OPERATOR_SDK_SHA256_linux_amd64) ;; \
		linux_arm64) sum=$(OPERATOR_SDK_SHA256_linux_arm64) ;; \
		darwin_amd64) sum=$(OPERATOR_SDK_SHA256_darwin_amd64) ;; \
		darwin_arm64) sum=$(OPERATOR_SDK_SHA256_darwin_arm64) ;; \
		*) echo "no pinned operator-sdk checksum for $${os}_$${arch}" >&2 ; exit 1 ;; \
	esac ;\
	curl -sSLfo $(OPERATOR_SDK).tmp https://github.com/operator-framework/operator-sdk/releases/download/$(OPERATOR_SDK_VERSION)/operator-sdk_$${os}_$${arch} ;\
	if command -v sha256sum >/dev/null ; then got=$$(sha256sum $(OPERATOR_SDK).tmp | cut -d' ' -f1) ;\
	else got=$$(shasum -a 256 $(OPERATOR_SDK).tmp | cut -d' ' -f1) ; fi ;\
	if [ "$$got" != "$$sum" ] ; then \
		rm -f $(OPERATOR_SDK).tmp ; echo "operator-sdk checksum mismatch: got $$got, want $$sum" >&2 ; exit 1 ;\
	fi ;\
	chmod +x $(OPERATOR_SDK).tmp ; mv $(OPERATOR_SDK).tmp $(OPERATOR_SDK) ;\
	}

.PHONY: kube-api-linter
kube-api-linter: $(KUBE_API_LINTER) ## Build golangci-lint with the kube-api-linter plugin if necessary.
# As .custom-gcl.yml says; it is built again when that file changes.
$(KUBE_API_LINTER): .custom-gcl.yml | $(GOLANGCI_LINT)
	$Qgrep -qx 'version: $(GOLANGCI_LINT_VERSION)' .custom-gcl.yml || { echo ".custom-gcl.yml and GOLANGCI_LINT_VERSION differ" >&2; exit 1; }
	$Q$(GOLANGCI_LINT) custom
	$Qtouch $@

.PHONY: govulncheck-bin
govulncheck-bin: $(GOVULNCHECK) ## Download govulncheck locally if necessary.
$(GOVULNCHECK): $(LOCALBIN)
	$(call go-install-tool,$(GOVULNCHECK),golang.org/x/vuln/cmd/govulncheck,$(GOVULNCHECK_VERSION))

# go-install-tool will 'go install' any package with custom target and name of binary, if it doesn't exist
# $1 - target path with name of binary (ideally with version)
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f $(1) ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
GOOS= GOARCH= GOBIN=$(LOCALBIN) go install $${package} ;\
mv "$$(echo "$(1)" | sed "s/-$(3)$$//")" $(1) ;\
}
endef
