/*
Copyright 2024.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package e2e

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"hyperspike.io/valkey-operator/test/utils"
)

const (
	namespace = "valkey-operator-system"
	// clusterName is the Valkey CR exercised by the scaling scenario. It has
	// no labels on purpose: unlabeled CRs used to crash the operator.
	clusterName = "e2e-scale"
	keyCount    = 1000
	// standaloneName is the Valkey CR run with cluster mode disabled.
	standaloneName = "e2e-standalone"
)

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

var (
	operatorImage = env("E2E_OPERATOR_IMAGE", "valkey-operator-e2e/valkey-operator:dev")
	sidecarImage  = env("E2E_SIDECAR_IMAGE", "valkey-operator-e2e/valkey-sidecar:dev")
	valkeyImage   = env("E2E_VALKEY_IMAGE", "valkey-operator-e2e/valkey:dev")
)

func kubectl(args ...string) (string, error) {
	out, err := utils.Run(exec.Command("kubectl", args...)) // #nosec G204
	return string(out), err
}

// valkeyCLI runs valkey-cli in pod with the given stdin (may be empty).
func valkeyCLI(pod, password, stdin string, args ...string) (string, error) {
	full := append([]string{"exec", "-i", pod, "-c", "valkey", "--", "valkey-cli", "-c", "-a", password, "--no-auth-warning"}, args...)
	cmd := exec.Command("kubectl", full...) // #nosec G204
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func scaleTo(shards int) {
	By(fmt.Sprintf("scaling the cluster to %d shards", shards))
	_, err := kubectl("patch", "valkey", clusterName, "--type", "merge",
		"-p", fmt.Sprintf(`{"spec":{"nodes":%d}}`, shards))
	Expect(err).NotTo(HaveOccurred())
	waitForCluster(shards)
}

// waitForCluster waits for the CR to report Ready with exactly `pods` pods.
// Ready now means cluster_state:ok, all slots assigned and the expected nodes.
func waitForCluster(pods int) {
	// Give the operator a moment to observe the change and flip Ready.
	time.Sleep(5 * time.Second)
	Eventually(func(g Gomega) {
		ready, err := kubectl("get", "valkey", clusterName, "-o", "jsonpath={.status.ready}")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(ready).To(Equal("true"))
		readyReplicas, err := kubectl("get", "sts", clusterName, "-o", "jsonpath={.status.readyReplicas}")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(readyReplicas).To(Equal(strconv.Itoa(pods)))
		names, err := kubectl("get", "pods", "-l", "app.kubernetes.io/instance="+clusterName, "-o", "name")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(utils.GetNonEmptyLines(names)).To(HaveLen(pods))
	}, 10*time.Minute, 5*time.Second).Should(Succeed())
}

func password() string {
	enc, err := kubectl("get", "secret", clusterName, "-o", "jsonpath={.data.password}")
	Expect(err).NotTo(HaveOccurred())
	pw, err := base64.StdEncoding.DecodeString(enc)
	Expect(err).NotTo(HaveOccurred())
	return string(pw)
}

func expectAllKeys(pw string) {
	By(fmt.Sprintf("checking all %d keys are still readable", keyCount))
	var b strings.Builder
	for i := 1; i <= keyCount; i++ {
		fmt.Fprintf(&b, "GET key:%d\n", i)
	}
	out, err := valkeyCLI(clusterName+"-0", pw, b.String())
	Expect(err).NotTo(HaveOccurred(), out)
	// valkey-cli -c reports each redirect it follows on its own line.
	lines := make([]string, 0, keyCount)
	for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if !strings.HasPrefix(l, "-> Redirected") {
			lines = append(lines, l)
		}
	}
	head := out
	if len(head) > 500 {
		head = head[:500]
	}
	Expect(lines).To(HaveLen(keyCount), "unexpected valkey-cli output: %q", head)
	for i, v := range lines {
		Expect(v).To(Equal(fmt.Sprintf("val:%d", i+1)), "key:%d", i+1)
	}

	info, err := valkeyCLI(clusterName+"-0", pw, "", "cluster", "info")
	Expect(err).NotTo(HaveOccurred())
	Expect(info).To(ContainSubstring("cluster_state:ok"))
	Expect(info).To(ContainSubstring("cluster_slots_assigned:16384"))
}

func expectNoOperatorPanics() {
	logs, err := kubectl("logs", "-n", namespace, "deploy/valkey-operator-controller-manager")
	Expect(err).NotTo(HaveOccurred())
	Expect(logs).NotTo(ContainSubstring("Observed a panic"))
}

var _ = Describe("valkey-operator", Ordered, func() {
	BeforeAll(func() {
		projectDir, err := utils.GetProjectDir()
		Expect(err).NotTo(HaveOccurred())

		if os.Getenv("E2E_SKIP_BUILD") == "" {
			By("building the operator, sidecar and valkey images")
			goarch := env("E2E_GOARCH", "amd64")
			cmd := exec.Command("make", "docker-build-manager", "docker-build-sidecar", // #nosec G204
				"GOARCH="+goarch,
				"IMG_CONTROLLER="+operatorImage, "IMG_SIDECAR="+sidecarImage, "IMG_VALKEY="+valkeyImage)
			cmd.Dir = projectDir
			_, err = utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred())
			cmd = exec.Command("make", "docker-build-valkey", "IMG_VALKEY="+valkeyImage) // #nosec G204
			cmd.Dir = projectDir
			_, err = utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred())
		}

		By("loading images into the cluster")
		for _, img := range []string{operatorImage, sidecarImage, valkeyImage} {
			Expect(utils.LoadImage(img)).To(Succeed())
		}

		By("deploying the operator")
		cmd := exec.Command("make", "kustomize")
		cmd.Dir = projectDir
		_, err = utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred())
		kustomize, err := filepath.Glob(filepath.Join(projectDir, "bin", "kustomize-*"))
		Expect(err).NotTo(HaveOccurred())
		Expect(kustomize).NotTo(BeEmpty())
		manifests, err := exec.Command(kustomize[0], "build", filepath.Join(projectDir, "config", "default")).Output() // #nosec G204
		Expect(err).NotTo(HaveOccurred())
		// Point the manifests at the images under test without touching the tree.
		rendered := string(manifests)
		rendered = strings.Replace(rendered, "image: localhost:5000/valkey-operator:1",
			"image: "+operatorImage+"\n        imagePullPolicy: IfNotPresent", 1)
		rendered = strings.ReplaceAll(rendered, `valkeyImage: ghcr.io/hyperspike/valkey:`, `valkeyImage: `+valkeyImage+` #`)
		rendered = strings.ReplaceAll(rendered, `exporterImage: ghcr.io/hyperspike/valkey-sidecar:`, `exporterImage: `+sidecarImage+` #`)
		Expect(rendered).To(ContainSubstring(operatorImage))
		Expect(rendered).To(ContainSubstring(valkeyImage))
		// --force-conflicts: the suite owns this deployment, even if the
		// operator was previously installed another way on this cluster.
		apply := exec.Command("kubectl", "apply", "--server-side", "--force-conflicts", "-f", "-")
		apply.Stdin = strings.NewReader(rendered)
		_, err = utils.Run(apply)
		Expect(err).NotTo(HaveOccurred())

		Eventually(func() error {
			_, err := kubectl("-n", namespace, "rollout", "status", "deploy/valkey-operator-controller-manager", "--timeout=10s")
			return err
		}, 3*time.Minute, 5*time.Second).Should(Succeed())
	})

	AfterAll(func() {
		if os.Getenv("E2E_KEEP") != "" {
			return
		}
		By("cleaning up")
		_, _ = kubectl("delete", "valkey", clusterName, "--ignore-not-found", "--wait=true")
		_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+clusterName, "--ignore-not-found")
		_, _ = kubectl("delete", "valkey", standaloneName, "--ignore-not-found", "--wait=true")
		_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+standaloneName, "--ignore-not-found")
		_, _ = kubectl("delete", "ns", namespace, "--ignore-not-found")
	})

	It("forms a cluster from an unlabeled CR", func() {
		manifest := fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  volumePermissions: true
`, clusterName)
		apply := exec.Command("kubectl", "apply", "-f", "-")
		apply.Stdin = strings.NewReader(manifest)
		_, err := utils.Run(apply)
		Expect(err).NotTo(HaveOccurred())
		waitForCluster(3)

		By(fmt.Sprintf("writing %d keys across all shards", keyCount))
		var b strings.Builder
		for i := 1; i <= keyCount; i++ {
			fmt.Fprintf(&b, "SET key:%d val:%d\n", i, i)
		}
		out, err := valkeyCLI(clusterName+"-0", password(), b.String())
		Expect(err).NotTo(HaveOccurred(), out)
		expectAllKeys(password())
	})

	It("keeps every key when scaling up", func() {
		scaleTo(4)
		expectAllKeys(password())
		scaleTo(5)
		expectAllKeys(password())
	})

	It("keeps every key when scaling down", func() {
		scaleTo(3)
		expectAllKeys(password())
	})

	It("runs a standalone server with cluster mode off", func() {
		manifest := fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  standalone: true
  volumePermissions: true
`, standaloneName)
		apply := exec.Command("kubectl", "apply", "-f", "-")
		apply.Stdin = strings.NewReader(manifest)
		_, err := utils.Run(apply)
		Expect(err).NotTo(HaveOccurred())

		time.Sleep(5 * time.Second)
		Eventually(func(g Gomega) {
			ready, err := kubectl("get", "valkey", standaloneName, "-o", "jsonpath={.status.ready}")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(ready).To(Equal("true"))
			replicas, err := kubectl("get", "sts", standaloneName, "-o", "jsonpath={.status.readyReplicas}")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(replicas).To(Equal("1"))
		}, 5*time.Minute, 5*time.Second).Should(Succeed())

		enc, err := kubectl("get", "secret", standaloneName, "-o", "jsonpath={.data.password}")
		Expect(err).NotTo(HaveOccurred())
		pw, err := base64.StdEncoding.DecodeString(enc)
		Expect(err).NotTo(HaveOccurred())
		pod := standaloneName + "-0"

		out, err := valkeyCLI(pod, string(pw), "", "config", "get", "cluster-enabled")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(strings.Fields(out)).To(Equal([]string{"cluster-enabled", "no"}))
		out, err = valkeyCLI(pod, string(pw), "", "info", "cluster")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(ContainSubstring("cluster_enabled:0"))

		By("writing keys from every slot to the single server")
		var b strings.Builder
		for i := 1; i <= 100; i++ {
			fmt.Fprintf(&b, "SET key:%d val:%d\n", i, i)
		}
		out, err = valkeyCLI(pod, string(pw), b.String())
		Expect(err).NotTo(HaveOccurred(), out)
		out, err = valkeyCLI(pod, string(pw), "", "dbsize")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(strings.TrimSpace(out)).To(Equal("100"))
	})

	It("never panics", func() {
		expectNoOperatorPanics()
	})
})
