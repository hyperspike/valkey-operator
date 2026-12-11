package e2e

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"hyperspike.io/valkey-operator/test/utils"
)

const (
	upgradeNamespace = "valkey-upgrade-e2e"
	// upgradeRelease isn't valkey-operator, the prefix of the cluster-scoped
	// objects the other suites' kustomize install leaves behind. It contains
	// it, as up to v0.4.0 the operator doesn't find the chart's ConfigMap
	// otherwise.
	upgradeRelease = "valkey-operator-upgrade"
	releasesURL    = "https://github.com/hyperspike/valkey-operator/releases"

	// upPinned names its own images. Nothing the operator does on its own
	// account may restart its pods.
	upPinned = "e2e-up-pinned"
	// upReplicas and upBare take the operator's default images, which the
	// upgrade changes.
	upReplicas = "e2e-up-replicas"
	upBare     = "e2e-up-bare"
)

// releasedVersion is the release to upgrade from: E2E_UPGRADE_FROM, or the
// latest.
func releasedVersion() string {
	if v := os.Getenv("E2E_UPGRADE_FROM"); v != "" {
		return v
	}
	resp, err := http.Head(releasesURL + "/latest")
	Expect(err).NotTo(HaveOccurred())
	Expect(resp.Body.Close()).To(Succeed())
	version := path.Base(resp.Request.URL.Path)
	Expect(version).To(HavePrefix("v"), "where %s/latest leads", releasesURL)
	return version
}

func helm(args ...string) string {
	dir, err := utils.GetProjectDir()
	Expect(err).NotTo(HaveOccurred())
	bin, err := filepath.Glob(filepath.Join(dir, "bin", "helm-v*"))
	Expect(err).NotTo(HaveOccurred())
	Expect(bin).NotTo(BeEmpty())
	out, err := utils.Run(exec.Command(bin[0], args...)) // #nosec G204
	Expect(err).NotTo(HaveOccurred())
	return string(out)
}

// headChart generates the chart of the code under test.
func headChart() string {
	dir, err := utils.GetProjectDir()
	Expect(err).NotTo(HaveOccurred())
	// helm-gen sets the operator's image in a tracked file.
	tracked := filepath.Join(dir, "config", "manager", "kustomization.yaml")
	before, err := os.ReadFile(tracked) // #nosec G304
	Expect(err).NotTo(HaveOccurred())
	defer func() { Expect(os.WriteFile(tracked, before, 0o600)).To(Succeed()) }()
	_, err = utils.Run(exec.Command("make", "helm-gen", "IMG_CONTROLLER="+operatorImage)) // #nosec G204
	Expect(err).NotTo(HaveOccurred())
	return filepath.Join(dir, "valkey-operator")
}

// rolling reports whether the named StatefulSet has pods of two revisions, or
// is about to.
func rolling(name string) (bool, error) {
	out, err := kubectl("get", "sts", name, "-o", "jsonpath={.status.currentRevision} {.status.updateRevision}")
	if err != nil {
		return false, err
	}
	f := strings.Fields(out)
	return len(f) == 2 && f[0] != f[1], nil
}

// The audit's item 3.6: an operator upgrade may replace pods only where the
// images it ships changed, one Valkey at a time, and goes on reconciling
// what it finds.
var _ = Describe("an operator upgrade from the last release", Ordered, Label("upgrade"), func() {
	var pinnedPods string
	// stoppedOperator is the replica count of the other suites' operator,
	// which this one stops while it runs its own.
	stoppedOperator := ""

	BeforeAll(func() {
		buildImages()
		// Two operators would both reconcile the Valkeys in default.
		if n, err := kubectl("-n", namespace, "get", "deploy/valkey-operator-controller-manager",
			"-o", "jsonpath={.spec.replicas}"); err == nil {
			By("stopping the operator the other suites deployed")
			stoppedOperator = n
			_, err := kubectl("-n", namespace, "scale", "deploy/valkey-operator-controller-manager", "--replicas=0")
			Expect(err).NotTo(HaveOccurred())
			Eventually(func() (string, error) {
				return kubectl("-n", namespace, "get", "pods", "-l", "control-plane=controller-manager", "-o", "name")
			}, 2*time.Minute, 2*time.Second).Should(BeEmpty())
		}
		_, err := utils.Run(exec.Command("make", "helm"))
		Expect(err).NotTo(HaveOccurred())

		version := releasedVersion()
		By("installing the operator " + version)
		chart := fmt.Sprintf("%s/download/%s/valkey-operator-%s.tgz", releasesURL, version, strings.TrimPrefix(version, "v"))
		// Helm installs CRDs only where there are none. Start from the
		// release's.
		crds := exec.Command("kubectl", "apply", "--server-side", "--force-conflicts", "-f", "-")
		crds.Stdin = strings.NewReader(helm("show", "crds", chart))
		_, err = utils.Run(crds)
		Expect(err).NotTo(HaveOccurred())
		helm("install", upgradeRelease, chart, "-n", upgradeNamespace, "--create-namespace", "--wait", "--timeout", "5m")
		released := helm("show", "values", chart)
		image := func(key string) string {
			_, v, found := strings.Cut(released, "  "+key+": ")
			Expect(found).To(BeTrue(), "no %s in the release's values", key)
			v, _, _ = strings.Cut(v, "\n")
			return strings.Trim(v, `"' `)
		}

		By("creating Valkeys with the release")
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  volumePermissions: true
  prometheus: true
  image: %s
  exporterImage: %s
---
apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  replicas: 1
  volumePermissions: true
  prometheus: true
---
apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  volumePermissions: true
  prometheus: true
`, upPinned, image("valkeyImage"), image("exporterImage"), upReplicas, upBare))).To(Succeed())
		waitForReady(upPinned, 3)
		waitForReady(upReplicas, 6)
		waitForReady(upBare, 3)
		for _, name := range []string{upPinned, upReplicas, upBare} {
			writeKeys(name, crPassword(name))
		}
		pinnedPods = podGenerations(upPinned)
	})

	AfterAll(func() {
		defer func() {
			if stoppedOperator != "" {
				By("starting the other suites' operator again")
				_, err := kubectl("-n", namespace, "scale", "deploy/valkey-operator-controller-manager", "--replicas="+stoppedOperator)
				Expect(err).NotTo(HaveOccurred())
			}
		}()
		if os.Getenv("E2E_KEEP") != "" {
			return
		}
		By("cleaning up")
		_, _ = kubectl("delete", "pod", writerPod, "--ignore-not-found", "--wait=false")
		for _, name := range []string{upPinned, upReplicas, upBare} {
			_, _ = kubectl("delete", "valkey", name, "--ignore-not-found", "--wait=true")
			_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+name, "--ignore-not-found")
		}
		helm("uninstall", upgradeRelease, "-n", upgradeNamespace, "--ignore-not-found", "--wait")
		_, _ = kubectl("delete", "ns", upgradeNamespace, "--ignore-not-found")
	})

	It("rolls the Valkeys on default images one at a time, without losing a write", func() {
		pw := crPassword(upReplicas)
		startWriter(upReplicas, pw)

		revisions := map[string]string{}
		for _, name := range []string{upReplicas, upBare} {
			rev, err := kubectl("get", "sts", name, "-o", "jsonpath={.status.currentRevision}")
			Expect(err).NotTo(HaveOccurred())
			revisions[name] = rev
		}

		By("upgrading the operator")
		// A registry may have a port: the tag is after the last colon.
		colon := strings.LastIndex(operatorImage, ":")
		repository, tag := operatorImage[:colon], operatorImage[colon+1:]
		helm("upgrade", upgradeRelease, headChart(), "-n", upgradeNamespace, "--wait", "--timeout", "5m",
			"--set", "controllerManager.manager.image.repository="+repository,
			"--set", "controllerManager.manager.image.tag="+tag,
			"--set", "config.valkeyImage="+valkeyImage,
			"--set", "config.exporterImage="+sidecarImage)

		waited := false
		Eventually(func(g Gomega) {
			a, err := rolling(upReplicas)
			g.Expect(err).NotTo(HaveOccurred())
			b, err := rolling(upBare)
			g.Expect(err).NotTo(HaveOccurred())
			Expect(a && b).To(BeFalse(), "both Valkeys roll at once")
			conds, err := kubectl("get", "valkey", upReplicas, upBare, "-o",
				`jsonpath={.items[*].status.conditions[?(@.type=="UpgradePending")].status}`)
			g.Expect(err).NotTo(HaveOccurred())
			waited = waited || strings.Contains(conds, "True")
			for name, before := range revisions {
				out, err := kubectl("get", "sts", name, "-o", "jsonpath={.status.currentRevision} {.spec.template.spec.containers[*].image}")
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(out).NotTo(HavePrefix(before + " "))
				g.Expect(out).To(ContainSubstring(valkeyImage))
				g.Expect(out).To(ContainSubstring(sidecarImage))
			}
			g.Expect(a || b).To(BeFalse())
		}, 25*time.Minute, time.Second).Should(Succeed())
		Expect(waited).To(BeTrue(), "neither Valkey reported that its upgrade waits")

		waitForReady(upReplicas, 6)
		waitForReady(upBare, 3)
		checkWrites(upReplicas, pw)
		expectKeys(upReplicas, pw)
		expectKeys(upBare, crPassword(upBare))
	})

	It("restarts no pod of a Valkey with its own images", func() {
		Expect(podGenerations(upPinned)).To(Equal(pinnedPods), "a change to the pod template reaches every "+
			"user's Valkeys when they upgrade. If it has to, say so in the release notes, and expect a paced rollout here")
		Eventually(func() (string, error) {
			return kubectl("get", "valkey", upPinned, "-o", "jsonpath={.status.workload.operatorVersion}")
		}, 2*time.Minute, 2*time.Second).ShouldNot(BeEmpty(), "the new operator records the workload")
	})

	It("goes on reconciling the Valkeys of the release", func() {
		By("scaling one out")
		_, err := kubectl("patch", "valkey", upPinned, "--type", "merge", "-p", `{"spec":{"nodes":4}}`)
		Expect(err).NotTo(HaveOccurred())
		waitForReady(upPinned, 4)
		expectNodeStatus(upPinned, 4, 0, false)
		expectKeys(upPinned, crPassword(upPinned))
		for _, pod := range utils.GetNonEmptyLines(pinnedPods) {
			Expect(podGenerations(upPinned)).To(ContainSubstring(pod))
		}

		logs, err := kubectl("logs", "-n", upgradeNamespace, "-l", "control-plane=controller-manager", "--tail=-1")
		Expect(err).NotTo(HaveOccurred())
		Expect(logs).NotTo(ContainSubstring("Observed a panic"))
	})
})
