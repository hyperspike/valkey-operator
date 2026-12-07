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
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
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
	// rolloutName is the Valkey CR with replicas whose pods are rolled while
	// a client keeps writing.
	rolloutName = "e2e-rollout"
	writerPod   = "e2e-writer"
	// maxWriteFailures is how many single writes may fail while the rollout
	// runs: a graceful failover pauses its shard for well under a second, an
	// ungraceful one fails writes for the whole cluster-node-timeout.
	maxWriteFailures = 10
	// tlsName is the TLS Valkey CR, with the external access proxy, whose
	// certificates are renewed while it runs.
	tlsName = "e2e-tls"
	// tlsIssuer is a CA Issuer: renewals keep the CA, as they do in a real
	// deployment, so peers on old and new certificates still trust each other.
	tlsIssuer = "e2e-tls-ca"
)

// installedCertManager records that the suite installed cert-manager, so it
// removes it again and leaves a pre-existing install alone.
var installedCertManager bool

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

// waitForReady waits for the named CR to report Ready with `pods` ready pods.
func waitForReady(name string, pods int) {
	time.Sleep(5 * time.Second)
	Eventually(func(g Gomega) {
		ready, err := kubectl("get", "valkey", name, "-o", "jsonpath={.status.ready}")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(ready).To(Equal("true"))
		readyReplicas, err := kubectl("get", "sts", name, "-o", "jsonpath={.status.readyReplicas}")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(readyReplicas).To(Equal(strconv.Itoa(pods)))
	}, 10*time.Minute, 5*time.Second).Should(Succeed())
}

// startWriter runs a pod that writes a key every 100ms to the named cluster,
// each write on its own connection through the Service and following MOVED
// redirects, so it sees every primary change as a client would.
func startWriter(cluster, pw string) {
	By("starting a client that writes a key every 100ms")
	_, _ = kubectl("delete", "pod", writerPod, "--ignore-not-found", "--wait=true")
	writer := fmt.Sprintf(`i=0; fail=0
while [ ! -f /tmp/stop ]; do
  i=$((i+1))
  out=$(timeout 2 valkey-cli -c -h %s -a "$PW" --no-auth-warning SET w:$i $i 2>&1 | tail -n 1)
  if [ "$out" != "OK" ]; then fail=$((fail+1)); echo "FAIL $i $out"; fi
  sleep 0.1
done
echo "DONE $i $fail"
sleep 3600`, cluster)
	_, err := kubectl("run", writerPod, "--image="+valkeyImage, "--image-pull-policy=IfNotPresent",
		"--restart=Never", "--env=PW="+pw, "--command", "--", "sh", "-c", writer)
	Expect(err).NotTo(HaveOccurred())
	Eventually(func() error {
		_, err := kubectl("wait", "pod", writerPod, "--for=condition=Ready", "--timeout=10s")
		return err
	}, 3*time.Minute, 5*time.Second).Should(Succeed())
}

// checkWrites stops the writer, checks how many writes failed and reads back
// every acknowledged one from the cluster.
func checkWrites(cluster, pw string) {
	By("checking the writes")
	_, err := kubectl("exec", writerPod, "--", "touch", "/tmp/stop")
	Expect(err).NotTo(HaveOccurred())
	var logs string
	Eventually(func(g Gomega) {
		logs, err = kubectl("logs", writerPod)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(logs).To(ContainSubstring("DONE "))
	}, time.Minute, 2*time.Second).Should(Succeed())
	var total, failed int
	failedKeys := map[int]bool{}
	for _, line := range strings.Split(logs, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) >= 2 && f[0] == "FAIL":
			n, _ := strconv.Atoi(f[1])
			failedKeys[n] = true
		case len(f) == 3 && f[0] == "DONE":
			total, _ = strconv.Atoi(f[1])
			failed, _ = strconv.Atoi(f[2])
		}
	}
	GinkgoWriter.Printf("writes: %d, failed: %d\n", total, failed)
	Expect(total).To(BeNumerically(">", 100))
	Expect(failed).To(BeNumerically("<=", maxWriteFailures), logs)

	By("reading back every acknowledged write")
	var b strings.Builder
	want := make([]string, 0, total)
	for i := 1; i <= total; i++ {
		if failedKeys[i] {
			continue
		}
		fmt.Fprintf(&b, "GET w:%d\n", i)
		want = append(want, strconv.Itoa(i))
	}
	out, err := valkeyCLI(cluster+"-0", pw, b.String())
	Expect(err).NotTo(HaveOccurred(), out)
	got := make([]string, 0, len(want))
	for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if !strings.HasPrefix(l, "-> Redirected") {
			got = append(got, l)
		}
	}
	Expect(got).To(Equal(want))
	_, _ = kubectl("delete", "pod", writerPod, "--ignore-not-found", "--wait=false")
}

// eventReasons lists the reasons of the events recorded for the named object.
func eventReasons(name string) string {
	events, err := kubectl("get", "events", "--field-selector", "involvedObject.name="+name,
		"-o", "jsonpath={range .items[*]}{.reason}{\"\\n\"}{end}")
	Expect(err).NotTo(HaveOccurred())
	return events
}

// waitForRollout waits until every pod of the named StatefulSet runs the
// revision that replaced `before`.
func waitForRollout(name, before string, pods int) {
	Eventually(func(g Gomega) {
		cur, err := kubectl("get", "sts", name, "-o",
			"jsonpath={.status.currentRevision} {.status.updateRevision} {.status.updatedReplicas}")
		g.Expect(err).NotTo(HaveOccurred())
		f := strings.Fields(cur)
		g.Expect(f).To(HaveLen(3))
		g.Expect(f[0]).NotTo(Equal(before))
		g.Expect(f[0]).To(Equal(f[1]))
		g.Expect(f[2]).To(Equal(strconv.Itoa(pods)))
	}, 20*time.Minute, 5*time.Second).Should(Succeed())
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

// secretSerial returns the serial of the certificate in a cert-manager Secret.
func secretSerial(g Gomega, secret string) *big.Int {
	enc, err := kubectl("get", "secret", secret, "-o", `jsonpath={.data.tls\.crt}`)
	g.Expect(err).NotTo(HaveOccurred())
	raw, err := base64.StdEncoding.DecodeString(enc)
	g.Expect(err).NotTo(HaveOccurred())
	block, _ := pem.Decode(raw)
	g.Expect(block).NotTo(BeNil(), "secret %s has no PEM certificate", secret)
	cert, err := x509.ParseCertificate(block.Bytes)
	g.Expect(err).NotTo(HaveOccurred())
	return cert.SerialNumber
}

// servedSerial returns the serial of the certificate served at addr, as seen
// from the valkey container of pod.
func servedSerial(g Gomega, pod, addr string) *big.Int {
	out, err := kubectl("exec", pod, "-c", "valkey", "--", "sh", "-c",
		"openssl s_client -connect "+addr+" </dev/null 2>/dev/null | openssl x509 -noout -serial")
	g.Expect(err).NotTo(HaveOccurred(), out)
	hex, ok := strings.CutPrefix(strings.TrimSpace(out), "serial=")
	g.Expect(ok).To(BeTrue(), "unexpected openssl output %q", out)
	serial, ok := new(big.Int).SetString(hex, 16)
	g.Expect(ok).To(BeTrue(), "unexpected serial %q", hex)
	return serial
}

// renewCertificate asks cert-manager to reissue a Certificate now, as
// `cmctl renew` does.
func renewCertificate(name string) {
	patch := fmt.Sprintf(`[{"op":"add","path":"/status/conditions/-","value":`+
		`{"type":"Issuing","status":"True","reason":"ManuallyTriggered","message":"renewed by the e2e suite","lastTransitionTime":%q}}]`,
		time.Now().UTC().Format(time.RFC3339))
	_, err := kubectl("patch", "certificate", name, "--subresource=status", "--type=json", "-p", patch)
	Expect(err).NotTo(HaveOccurred())
}

// podGenerations lists every pod of the CR with its UID and container
// restart counts, which change if anything was restarted or replaced.
func podGenerations(name string) string {
	out, err := kubectl("get", "pods", "-l", "app.kubernetes.io/instance="+name, "-o",
		`jsonpath={range .items[*]}{.metadata.name} {.metadata.uid} {.status.containerStatuses[*].restartCount}{"\n"}{end}`)
	Expect(err).NotTo(HaveOccurred())
	return out
}

func apply(manifest string) error {
	cmd := exec.Command("kubectl", "apply", "-f", "-")
	cmd.Stdin = strings.NewReader(manifest)
	_, err := utils.Run(cmd)
	return err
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
		// The image tag doesn't change between runs, so an operator already
		// deployed would keep running the previous build.
		_, err = kubectl("-n", namespace, "rollout", "restart", "deploy/valkey-operator-controller-manager")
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
		_, _ = kubectl("delete", "pod", writerPod, "--ignore-not-found", "--wait=false")
		_, _ = kubectl("delete", "valkey", rolloutName, "--ignore-not-found", "--wait=true")
		_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+rolloutName, "--ignore-not-found")
		_, _ = kubectl("delete", "valkey", standaloneName, "--ignore-not-found", "--wait=true")
		_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+standaloneName, "--ignore-not-found")
		_, _ = kubectl("delete", "valkey", tlsName, "--ignore-not-found", "--wait=true")
		_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+tlsName, "--ignore-not-found")
		// cert-manager leaves the Secrets it issued behind.
		_, _ = kubectl("delete", "secret", tlsName+"-tls", tlsName+"-proxy-tls", tlsIssuer, "--ignore-not-found")
		_, _ = kubectl("delete", "issuer", tlsIssuer, "e2e-selfsigned", "--ignore-not-found")
		_, _ = kubectl("delete", "certificate", tlsIssuer, "--ignore-not-found")
		_, _ = kubectl("delete", "ns", namespace, "--ignore-not-found")
		if installedCertManager {
			utils.UninstallCertManager()
		}
	})

	It("applies its own CRD at startup", func() {
		crd, err := kubectl("get", "crd", "valkeys.hyperspike.io", "-o",
			`jsonpath={.metadata.annotations.hyperspike\.io/operator-version} {.metadata.managedFields[*].manager}`)
		Expect(err).NotTo(HaveOccurred())
		f := strings.Fields(crd)
		Expect(f).NotTo(BeEmpty())
		Expect(f[1:]).To(ContainElement("valkey-operator"))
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

	It("rolls a cluster without replicas through surge pods", func() {
		pw := password()
		startWriter(clusterName, pw)

		By("changing the config, which rolls every pod")
		before, err := kubectl("get", "sts", clusterName, "-o", "jsonpath={.status.currentRevision}")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("patch", "valkey", clusterName, "--type", "merge",
			"-p", `{"spec":{"extraConfig":"# e2e surge rollout\n"}}`)
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() error {
			_, err := kubectl("get", "sts", clusterName+"-surge")
			return err
		}, 5*time.Minute, 2*time.Second).Should(Succeed())
		waitForRollout(clusterName, before, 3)

		By("removing the surge pods once the shards fail back")
		Eventually(func(g Gomega) {
			names, err := kubectl("get", "pods", "-l",
				"app.kubernetes.io/component=valkey-surge,app.kubernetes.io/instance="+clusterName, "-o", "name")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(utils.GetNonEmptyLines(names)).To(BeEmpty())
			_, err = kubectl("get", "sts", clusterName+"-surge")
			g.Expect(err).To(HaveOccurred())
		}, 10*time.Minute, 5*time.Second).Should(Succeed())
		waitForCluster(3)

		By("leaving no surge node behind")
		Eventually(func(g Gomega) {
			nodes, err := valkeyCLI(clusterName+"-0", pw, "", "cluster", "nodes")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(utils.GetNonEmptyLines(nodes)).To(HaveLen(3), nodes)
		}, 3*time.Minute, 5*time.Second).Should(Succeed())

		checkWrites(clusterName, pw)
		expectAllKeys(pw)
		Expect(eventReasons(clusterName)).NotTo(ContainSubstring("FailoverTimeout"))
	})

	It("hibernates and wakes with every key", func() {
		By("hibernating the cluster")
		_, err := kubectl("annotate", "valkey", clusterName, "hyperspike.io/hibernation=on", "--overwrite")
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			names, err := kubectl("get", "pods", "-l", "app.kubernetes.io/instance="+clusterName, "-o", "name")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(utils.GetNonEmptyLines(names)).To(BeEmpty())
			cond, err := kubectl("get", "valkey", clusterName, "-o",
				`jsonpath={.status.conditions[?(@.type=="Hibernated")].status}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(cond).To(Equal("True"))
		}, 5*time.Minute, 5*time.Second).Should(Succeed())
		ready, err := kubectl("get", "valkey", clusterName, "-o", "jsonpath={.status.ready}")
		Expect(err).NotTo(HaveOccurred())
		Expect(ready).To(Equal("false"))
		// Earlier scale-downs retain the removed pods' claims too.
		pvcs, err := kubectl("get", "pvc", "-l", "app.kubernetes.io/instance="+clusterName, "-o", "name")
		Expect(err).NotTo(HaveOccurred())
		for i := 0; i < 3; i++ {
			Expect(utils.GetNonEmptyLines(pvcs)).To(ContainElement(fmt.Sprintf("persistentvolumeclaim/valkey-data-%s-%d", clusterName, i)))
		}

		By("waking the cluster")
		_, err = kubectl("annotate", "valkey", clusterName, "hyperspike.io/hibernation-")
		Expect(err).NotTo(HaveOccurred())
		waitForCluster(3)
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

	It("rolls a cluster with replicas without failing writes", func() {
		manifest := fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  replicas: 1
  volumePermissions: true
`, rolloutName)
		apply := exec.Command("kubectl", "apply", "-f", "-")
		apply.Stdin = strings.NewReader(manifest)
		_, err := utils.Run(apply)
		Expect(err).NotTo(HaveOccurred())
		waitForReady(rolloutName, 6)

		enc, err := kubectl("get", "secret", rolloutName, "-o", "jsonpath={.data.password}")
		Expect(err).NotTo(HaveOccurred())
		pwBytes, err := base64.StdEncoding.DecodeString(enc)
		Expect(err).NotTo(HaveOccurred())
		pw := string(pwBytes)

		startWriter(rolloutName, pw)

		By("changing the config, which rolls every pod")
		before, err := kubectl("get", "sts", rolloutName, "-o", "jsonpath={.status.currentRevision}")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("patch", "valkey", rolloutName, "--type", "merge",
			"-p", `{"spec":{"extraConfig":"# e2e rollout\n"}}`)
		Expect(err).NotTo(HaveOccurred())
		waitForRollout(rolloutName, before, 6)
		waitForReady(rolloutName, 6)

		By("deleting a primary's pod, which hands its slots over in preStop")
		var primary string
		for i := 0; i < 6; i++ {
			pod := fmt.Sprintf("%s-%d", rolloutName, i)
			out, err := valkeyCLI(pod, pw, "", "role")
			Expect(err).NotTo(HaveOccurred(), out)
			if strings.HasPrefix(out, "master") {
				primary = pod
				break
			}
		}
		Expect(primary).NotTo(BeEmpty())
		_, err = kubectl("delete", "pod", primary, "--wait=true")
		Expect(err).NotTo(HaveOccurred())
		waitForReady(rolloutName, 6)

		checkWrites(rolloutName, pw)

		Expect(eventReasons(rolloutName)).NotTo(ContainSubstring("FailoverTimeout"))
	})

	It("loads renewed certificates without restarting any pod", func() {
		if _, err := kubectl("get", "crd", "certificates.cert-manager.io"); err != nil {
			By("installing cert-manager")
			Expect(utils.InstallCertManager()).To(Succeed())
			installedCertManager = true
		}

		By("creating a CA issuer")
		issuers := fmt.Sprintf(`apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: e2e-selfsigned
  namespace: default
spec:
  selfSigned: {}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: %[1]s
  namespace: default
spec:
  isCA: true
  commonName: %[1]s
  secretName: %[1]s
  privateKey:
    algorithm: ECDSA
    size: 256
  issuerRef:
    name: e2e-selfsigned
    kind: Issuer
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata:
  name: %[1]s
  namespace: default
spec:
  ca:
    secretName: %[1]s
`, tlsIssuer)
		// The webhook can take a moment after a fresh install.
		Eventually(func() error { return apply(issuers) }, 2*time.Minute, 5*time.Second).Should(Succeed())
		_, err := kubectl("wait", "issuer", tlsIssuer, "--for=condition=Ready", "--timeout=2m")
		Expect(err).NotTo(HaveOccurred())

		By("creating a TLS cluster with the external access proxy")
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  tls: true
  volumePermissions: true
  issuerRef:
    name: %s
    kind: Issuer
  externalAccess:
    enabled: true
    type: Proxy
`, tlsName, tlsIssuer))).To(Succeed())
		waitForReady(tlsName, 3)
		Eventually(func() error {
			_, err := kubectl("rollout", "status", "deploy/"+tlsName+"-proxy", "--timeout=10s")
			return err
		}, 5*time.Minute, 5*time.Second).Should(Succeed())

		pods := []string{tlsName + "-0", tlsName + "-1", tlsName + "-2"}
		proxyAddr := tlsName + "-proxy:6379"
		// Every TLS endpoint, by the Secret whose certificate it must serve.
		expectServed := func(g Gomega, server, proxy *big.Int) {
			for _, pod := range pods {
				g.Expect(servedSerial(g, pod, "127.0.0.1:6379")).To(Equal(server), "%s serves a stale certificate", pod)
			}
			g.Expect(servedSerial(g, pods[0], proxyAddr)).To(Equal(proxy), "the proxy serves a stale certificate")
		}
		var oldServer, oldProxy *big.Int
		Eventually(func(g Gomega) {
			oldServer = secretSerial(g, tlsName+"-tls")
			oldProxy = secretSerial(g, tlsName+"-proxy-tls")
			expectServed(g, oldServer, oldProxy)
		}, 2*time.Minute, 5*time.Second).Should(Succeed())
		before := podGenerations(tlsName)

		By("renewing the server and proxy certificates")
		renewCertificate(tlsName)
		renewCertificate(tlsName + "-proxy")
		var newServer, newProxy *big.Int
		Eventually(func(g Gomega) {
			newServer = secretSerial(g, tlsName+"-tls")
			newProxy = secretSerial(g, tlsName+"-proxy-tls")
			g.Expect(newServer).NotTo(Equal(oldServer))
			g.Expect(newProxy).NotTo(Equal(oldProxy))
		}, 2*time.Minute, 5*time.Second).Should(Succeed())

		By("waiting for every endpoint to serve the new certificates")
		// The kubelet refreshes mounted Secrets within about a minute, and
		// Valkey checks its files every 60s.
		Eventually(func(g Gomega) {
			expectServed(g, newServer, newProxy)
		}, 6*time.Minute, 10*time.Second).Should(Succeed())

		Expect(podGenerations(tlsName)).To(Equal(before), "a pod was restarted or replaced")

		enc, err := kubectl("get", "secret", tlsName, "-o", "jsonpath={.data.password}")
		Expect(err).NotTo(HaveOccurred())
		pw, err := base64.StdEncoding.DecodeString(enc)
		Expect(err).NotTo(HaveOccurred())
		// The cluster bus and replication run over TLS too.
		out, err := kubectl("exec", pods[0], "-c", "valkey", "--", "valkey-cli", "--tls",
			"--cacert", "/etc/valkey/certs/ca.crt", "-a", string(pw), "--no-auth-warning", "cluster", "info")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(ContainSubstring("cluster_state:ok"))
	})

	It("never panics", func() {
		expectNoOperatorPanics()
	})
})
