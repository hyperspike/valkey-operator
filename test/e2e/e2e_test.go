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
	"encoding/json"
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
	// haName is the Valkey CR with a primary and replicas that its Sentinels
	// fail over, behind HAProxy.
	haName = "e2e-ha"
	// failoverName is the standalone Valkey CR with a primary and replicas
	// that the operator fails over, without Sentinel.
	failoverName = "e2e-failover"
	// rolloutName is the Valkey CR with replicas whose pods are rolled while
	// a client keeps writing. Its primaryPlacement is Any: its specs check
	// that a stopped primary comes back as a replica, and spreading the
	// primaries over CI's two workers would promote it again (#550). The
	// e2e-spread Valkey covers spreading.
	rolloutName = "e2e-rollout"
	// ephemeralName is the Valkey CR with replicas on emptyDir, whose
	// replaced pods come back empty and resync from their shard.
	ephemeralName = "e2e-ephemeral"
	writerPod     = "e2e-writer"
	// rotateName is the Valkey CR whose password is rotated while it runs.
	rotateName = "e2e-rotate"
	// maxWriteFailures is how many single writes may fail while the rollout
	// runs: a graceful failover pauses its shard for well under a second, an
	// ungraceful one fails writes for the whole cluster-node-timeout.
	maxWriteFailures = 10
	// tlsName is the TLS Valkey CR, with the external access proxy, whose
	// certificates are renewed while it runs.
	tlsName = "e2e-tls"
	// The backup spec's S3 store, Valkeys and backups.
	s3Name         = "e2e-s3"
	backupSource   = "e2e-backup-src"
	backupRestored = "e2e-restored"
	backupObject   = "e2e-backup"
	backupSchedule = "e2e-schedule"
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

// valkeyCLIAs runs valkey-cli in a pod as an ACL user.
func valkeyCLIAs(pod, user, password string, args ...string) (string, error) { // nolint:unparam // for any user
	full := append([]string{"exec", pod, "-c", "valkey", "--", "valkey-cli", "-c", "--user", user, "--pass", password, "--no-auth-warning"}, args...)
	out, err := exec.Command("kubectl", full...).CombinedOutput() // #nosec G204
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

// nodeStatus mirrors an entry of status.nodes.
type nodeStatus struct {
	Name      string `json:"name"`
	ID        string `json:"id"`
	Role      string `json:"role"`
	Primary   string `json:"primary"`
	Slots     string `json:"slots"`
	Synced    bool   `json:"synced"`
	Reachable bool   `json:"reachable"`
	Host      string `json:"host"`
}

// nodeRole is a pod's role in the named CR's status.nodes.
func nodeRole(name, pod string) string {
	nodes, err := getNodeStatus(name)
	Expect(err).NotTo(HaveOccurred())
	for _, n := range nodes {
		if n.Name == pod {
			return n.Role
		}
	}
	return ""
}

// getNodeStatus reads the named CR's status.nodes.
func getNodeStatus(name string) ([]nodeStatus, error) {
	out, err := kubectl("get", "valkey", name, "-o", "jsonpath={.status.nodes}")
	if err != nil || strings.TrimSpace(out) == "" {
		return nil, err
	}
	var nodes []nodeStatus
	err = json.Unmarshal([]byte(out), &nodes)
	return nodes, err
}

// slotCount counts the slots in a status.nodes slots string ("0-100,200").
func slotCount(slots string) int {
	n := 0
	for _, r := range strings.Split(slots, ",") {
		if r == "" {
			continue
		}
		start, end, found := strings.Cut(r, "-")
		s, _ := strconv.Atoi(start)
		e := s
		if found {
			e, _ = strconv.Atoi(end)
		}
		n += e - s + 1
	}
	return n
}

// expectNodeStatus waits for the named CR's status.nodes to list `primaries`
// primaries and `replicas` replicas, all reachable on a host. A cluster's
// primaries must own every slot between them and each replica must name one
// of them and be synced. A standalone server has no node ID or slots.
func expectNodeStatus(name string, primaries, replicas int, standalone bool) {
	Eventually(func(g Gomega) {
		nodes, err := getNodeStatus(name)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(nodes).To(HaveLen(primaries + replicas))
		primaryPods := map[string]bool{}
		slots := 0
		for _, n := range nodes {
			g.Expect(n.Reachable).To(BeTrue(), n.Name)
			g.Expect(n.Host).NotTo(BeEmpty(), n.Name)
			if n.Role == "primary" {
				primaryPods[n.Name] = true
				slots += slotCount(n.Slots)
			}
			if standalone {
				g.Expect(n.ID).To(BeEmpty(), n.Name)
			} else {
				g.Expect(n.ID).NotTo(BeEmpty(), n.Name)
			}
		}
		g.Expect(primaryPods).To(HaveLen(primaries))
		if !standalone {
			g.Expect(slots).To(Equal(16384))
		}
		for _, n := range nodes {
			if n.Role != "replica" {
				continue
			}
			g.Expect(primaryPods).To(HaveKey(n.Primary), n.Name)
			g.Expect(n.Synced).To(BeTrue(), n.Name)
		}
	}, 2*time.Minute, 5*time.Second).Should(Succeed())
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
	total, failed, lost := stopWriter(cluster, pw)
	Expect(total).To(BeNumerically(">", 100))
	Expect(failed).To(BeNumerically("<=", maxWriteFailures))
	Expect(lost).To(BeEmpty(), "acknowledged writes that are gone")
}

// stopWriter stops the writer and reads back every write the cluster
// acknowledged. It returns how many writes there were, how many failed, and
// the acknowledged ones that are gone.
func stopWriter(cluster, pw string) (total, failed int, lost []int) {
	By("checking the writes")
	_, err := kubectl("exec", writerPod, "--", "touch", "/tmp/stop")
	Expect(err).NotTo(HaveOccurred())
	var logs string
	Eventually(func(g Gomega) {
		logs, err = kubectl("logs", writerPod)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(logs).To(ContainSubstring("DONE "))
	}, time.Minute, 2*time.Second).Should(Succeed())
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

	By("reading back every acknowledged write")
	var b strings.Builder
	var acked []int
	for i := 1; i <= total; i++ {
		if !failedKeys[i] {
			fmt.Fprintf(&b, "GET w:%d\n", i)
			acked = append(acked, i)
		}
	}
	out, err := valkeyCLI(readyPod(cluster), pw, b.String())
	Expect(err).NotTo(HaveOccurred(), out)
	got := replies(out)
	Expect(got).To(HaveLen(len(acked)), "one reply per read")
	for i, n := range acked {
		if got[i] != strconv.Itoa(n) {
			lost = append(lost, n)
		}
	}
	GinkgoWriter.Printf("writes: %d, failed: %d, lost: %d\n%s\n", total, failed, len(lost), logs)
	_, _ = kubectl("delete", "pod", writerPod, "--ignore-not-found", "--wait=false")
	return total, failed, lost
}

// readyPod is one of the cluster's pods that is Ready and not going away:
// <cluster>-0, or <cluster>-0-0 with one StatefulSet per node, or any other.
// Right after a rollout or a scale down, the first listed may be neither.
func readyPod(cluster string) string {
	var name string
	Eventually(func(g Gomega) {
		out, err := kubectl("get", "pods", "-l", "app.kubernetes.io/instance="+cluster+",app.kubernetes.io/component=valkey",
			"-o", "json")
		g.Expect(err).NotTo(HaveOccurred(), out)
		var list struct {
			Items []struct {
				Metadata struct {
					Name              string  `json:"name"`
					DeletionTimestamp *string `json:"deletionTimestamp"`
				} `json:"metadata"`
				Status struct {
					Conditions []struct {
						Type   string `json:"type"`
						Status string `json:"status"`
					} `json:"conditions"`
				} `json:"status"`
			} `json:"items"`
		}
		g.Expect(json.Unmarshal([]byte(out), &list)).To(Succeed())
		for _, p := range list.Items {
			if p.Metadata.DeletionTimestamp != nil {
				continue
			}
			for _, c := range p.Status.Conditions {
				if c.Type == "Ready" && c.Status == "True" {
					name = p.Metadata.Name
					return
				}
			}
		}
		g.Expect(name).NotTo(BeEmpty(), "a Ready pod of %s", cluster)
	}, 2*time.Minute, 2*time.Second).Should(Succeed())
	return name
}

// replies are the lines valkey-cli -c printed, without the ones that report a
// redirect it followed.
func replies(out string) []string {
	var lines []string
	for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if !strings.HasPrefix(l, "-> Redirected") {
			lines = append(lines, l)
		}
	}
	return lines
}

// dumpOnFailure writes what a failed spec needs to tell a handover that never
// happened from one undone later to the GinkgoWriter, which the report shows
// only for a failed spec: each pod's host, CLUSTER NODES and INFO
// replication, the Valkey's and its pods' events, and the operator's logs
// since the spec started. For DeferCleanup, which runs it after the spec.
func dumpOnFailure(name string, pods int) {
	if !CurrentSpecReport().Failed() {
		return
	}
	w := GinkgoWriter
	section := func(title, out string, err error) {
		_, _ = fmt.Fprintf(w, "\n===== %s =====\n%s\n", title, strings.TrimRight(out, "\n"))
		if err != nil {
			_, _ = fmt.Fprintf(w, "(error: %v)\n", err)
		}
	}
	out, err := kubectl("get", "pods", "-l", "app.kubernetes.io/instance="+name, "-o", "wide")
	section("pods of "+name, out, err)
	pw, err := kubectl("get", "secret", name, "-o", "jsonpath={.data.password}")
	if err == nil {
		b, derr := base64.StdEncoding.DecodeString(pw)
		pw, err = string(b), derr
	}
	if err != nil {
		section("password of "+name, "", err)
	} else {
		for i := range pods {
			pod := fmt.Sprintf("%s-%d", name, i)
			out, err := valkeyCLI(pod, pw, "", "cluster", "nodes")
			section(pod+": CLUSTER NODES", out, err)
			out, err = valkeyCLI(pod, pw, "", "info", "replication")
			section(pod+": INFO replication", out, err)
		}
	}
	out, err = kubectl("get", "valkey", name, "-o", "jsonpath={.status.nodes}")
	section(name+": status.nodes", out, err)
	out, err = kubectl("get", "events", "--sort-by=.lastTimestamp", "-o",
		`jsonpath={range .items[*]}{.lastTimestamp} {.involvedObject.name} {.type} {.reason}: {.message}{"\n"}{end}`)
	if err == nil {
		var lines []string
		for _, l := range utils.GetNonEmptyLines(out) {
			if f := strings.Fields(l); len(f) > 1 && (f[1] == name || strings.HasPrefix(f[1], name+"-")) {
				lines = append(lines, l)
			}
		}
		out = strings.Join(lines, "\n")
	}
	section("events of "+name+" and its pods", out, err)
	out, err = kubectl("logs", "-n", namespace, "deploy/valkey-operator-controller-manager",
		"--since-time="+CurrentSpecReport().StartTime.UTC().Format(time.RFC3339), "--tail=3000")
	section("operator logs since the spec started", out, err)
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

const noSuchImage = "localhost/no-such-valkey:0"

// breakImage gives a Valkey an image that doesn't exist and waits until pod
// can't pull it. It returns the revision the pods were on.
func breakImage(name, pod string) string {
	By("setting an image that can't be pulled")
	before, err := kubectl("get", "sts", name, "-o", "jsonpath={.status.currentRevision}")
	Expect(err).NotTo(HaveOccurred())
	_, err = kubectl("patch", "valkey", name, "--type", "merge", "-p", fmt.Sprintf(`{"spec":{"image":%q}}`, noSuchImage))
	Expect(err).NotTo(HaveOccurred())
	waitForBadImage(pod)
	return before
}

func waitForBadImage(pod string) {
	Eventually(func(g Gomega) {
		reason, err := kubectl("get", "pod", pod, "-o",
			"jsonpath={.status.initContainerStatuses[*].state.waiting.reason} {.status.containerStatuses[*].state.waiting.reason}")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(reason).To(Or(ContainSubstring("ErrImagePull"), ContainSubstring("ImagePullBackOff")))
	}, 10*time.Minute, 2*time.Second).Should(Succeed())
}

// repairImage takes the image breakImage set back, with another change so that
// the result is a template no pod has had.
func repairImage(name string) {
	By("correcting the image")
	_, err := kubectl("patch", "valkey", name, "--type", "merge",
		"-p", `{"spec":{"image":null,"extraConfig":"# e2e repaired\n"}}`)
	Expect(err).NotTo(HaveOccurred())
}

// podIndex is the StatefulSet ordinal of a pod.
func podIndex(pod string) int {
	i, err := strconv.Atoi(pod[strings.LastIndex(pod, "-")+1:])
	Expect(err).NotTo(HaveOccurred())
	return i
}

func password() string {
	enc, err := kubectl("get", "secret", clusterName, "-o", "jsonpath={.data.password}")
	Expect(err).NotTo(HaveOccurred())
	pw, err := base64.StdEncoding.DecodeString(enc)
	Expect(err).NotTo(HaveOccurred())
	return string(pw)
}

// writeKeys writes the dataset expectKeys reads back to the named CR.
func writeKeys(name, pw string) {
	writeKeysVia(name+"-0", pw)
}

// writeKeysVia is writeKeys through the named pod.
func writeKeysVia(pod, pw string) {
	By(fmt.Sprintf("writing %d keys across all shards", keyCount))
	var b strings.Builder
	for i := 1; i <= keyCount; i++ {
		fmt.Fprintf(&b, "SET key:%d val:%d\n", i, i)
	}
	out, err := valkeyCLI(pod, pw, b.String())
	Expect(err).NotTo(HaveOccurred(), out)
}

func expectAllKeys(pw string) {
	expectKeys(clusterName, pw)
}

// expectKeys checks that the named CR serves every key writeKeys wrote, and
// every slot.
func expectKeys(name, pw string) {
	expectKeysVia(name+"-0", pw)
}

// expectKeysVia is expectKeys through the named pod.
func expectKeysVia(pod, pw string) {
	By(fmt.Sprintf("checking all %d keys are still readable", keyCount))
	var b strings.Builder
	for i := 1; i <= keyCount; i++ {
		fmt.Fprintf(&b, "GET key:%d\n", i)
	}
	out, err := valkeyCLI(pod, pw, b.String())
	Expect(err).NotTo(HaveOccurred(), out)
	lines := replies(out)
	head := out
	if len(head) > 500 {
		head = head[:500]
	}
	Expect(lines).To(HaveLen(keyCount), "unexpected valkey-cli output: %q", head)
	for i, v := range lines {
		Expect(v).To(Equal(fmt.Sprintf("val:%d", i+1)), "key:%d", i+1)
	}

	info, err := valkeyCLI(pod, pw, "", "cluster", "info")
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

// crPassword returns the password of the named CR.
func crPassword(name string) string {
	enc, err := kubectl("get", "secret", name, "-o", "jsonpath={.data.password}")
	Expect(err).NotTo(HaveOccurred())
	pw, err := base64.StdEncoding.DecodeString(enc)
	Expect(err).NotTo(HaveOccurred())
	return string(pw)
}

// restartOperator deletes the operator's pod and waits for its replacement.
func restartOperator() {
	By("restarting the operator")
	_, err := kubectl("-n", namespace, "delete", "pod", "-l", "control-plane=controller-manager", "--wait=true")
	Expect(err).NotTo(HaveOccurred())
	Eventually(func() error {
		_, err := kubectl("-n", namespace, "rollout", "status", "deploy/valkey-operator-controller-manager", "--timeout=10s")
		return err
	}, 3*time.Minute, 5*time.Second).Should(Succeed())
}

// waitForPartitionBelow waits until a rollout of the named StatefulSet away
// from revision `before` has its RollingUpdate partition below n: the pods
// from n-1 up are being or have been rolled.
func waitForPartitionBelow(name, before string, n int) {
	Eventually(func(g Gomega) {
		out, err := kubectl("get", "sts", name, "-o",
			"jsonpath={.status.updateRevision} {.spec.updateStrategy.rollingUpdate.partition}")
		g.Expect(err).NotTo(HaveOccurred())
		f := strings.Fields(out)
		g.Expect(f).To(HaveLen(2), out)
		g.Expect(f[0]).NotTo(Equal(before), "the rollout has not started")
		p, err := strconv.Atoi(f[1])
		g.Expect(err).NotTo(HaveOccurred(), out)
		g.Expect(p).To(BeNumerically("<", n))
	}, 15*time.Minute, 2*time.Second).Should(Succeed())
}

// primaryWatch samples, about once a second, which node owns each shard's
// slots, so a test can count how often each shard failed over. Events can't
// tell: the recorder merges and rate-limits them.
type primaryWatch struct {
	stop chan struct{}
	done chan struct{}
	// owners maps each shard (its first slot) to the node IDs that owned it,
	// in order, repeats collapsed.
	owners map[int][]string
}

func watchPrimaries(name, pw string, pods int) *primaryWatch {
	w := &primaryWatch{stop: make(chan struct{}), done: make(chan struct{}), owners: map[int][]string{}}
	go func() {
		defer GinkgoRecover()
		defer close(w.done)
		for {
			select {
			case <-w.stop:
				return
			case <-time.After(time.Second):
			}
			for i := 0; i < pods; i++ {
				out, err := valkeyCLI(fmt.Sprintf("%s-%d", name, i), pw, "", "cluster", "nodes")
				if err != nil {
					continue
				}
				for shard, id := range slotOwners(out) {
					if o := w.owners[shard]; len(o) == 0 || o[len(o)-1] != id {
						w.owners[shard] = append(o, id)
					}
				}
				break
			}
		}
	}()
	return w
}

// Stop ends the sampling and returns the owners of each shard.
func (w *primaryWatch) Stop() map[int][]string {
	close(w.stop)
	<-w.done
	return w.owners
}

// slotOwners maps the first slot of each healthy primary in CLUSTER NODES
// output to its node ID.
func slotOwners(nodes string) map[int]string {
	out := map[int]string{}
	for _, l := range utils.GetNonEmptyLines(nodes) {
		f := strings.Fields(l)
		if len(f) < 9 || !strings.Contains(f[2], "master") || strings.Contains(f[2], "fail") {
			continue
		}
		first := -1
		for _, r := range f[8:] {
			if strings.HasPrefix(r, "[") {
				continue
			}
			start, _, _ := strings.Cut(r, "-")
			n, err := strconv.Atoi(start)
			if err == nil && (first < 0 || n < first) {
				first = n
			}
		}
		if first >= 0 {
			out[first] = f[0]
		}
	}
	return out
}

// expectFailovers checks every one of `shards` shards changed hands exactly
// `times` times.
func expectFailovers(owners map[int][]string, shards, times int) {
	GinkgoWriter.Printf("shard owners: %v\n", owners)
	Expect(owners).To(HaveLen(shards), "%v", owners)
	for shard, o := range owners {
		Expect(o).To(HaveLen(times+1), "shard at slot %d: %v", shard, owners)
	}
}

// expectFailoversAtMost is expectFailovers for a rollout whose number of
// handovers depends on where the primaries sit: a primary on a high ordinal
// is rolled first and handed to a replica not yet rolled, which then hands
// the shard over again.
func expectFailoversAtMost(owners map[int][]string, shards, times int) {
	GinkgoWriter.Printf("shard owners: %v\n", owners)
	Expect(owners).To(HaveLen(shards), "%v", owners)
	for shard, o := range owners {
		Expect(len(o)).To(BeNumerically("<=", times+1), "shard at slot %d: %v", shard, owners)
	}
}

// expectClusterNodes waits until every pod of the named CR lists exactly
// `pods` healthy nodes: no surge pod and no stale node ID left behind.
func expectClusterNodes(name, pw string, pods int) {
	By(fmt.Sprintf("checking every node knows exactly the %d pods", pods))
	Eventually(func(g Gomega) {
		for i := 0; i < pods; i++ {
			nodes, err := valkeyCLI(fmt.Sprintf("%s-%d", name, i), pw, "", "cluster", "nodes")
			g.Expect(err).NotTo(HaveOccurred(), nodes)
			lines := utils.GetNonEmptyLines(nodes)
			g.Expect(lines).To(HaveLen(pods), nodes)
			for _, l := range lines {
				g.Expect(l).NotTo(MatchRegexp(`\b(fail\??|noaddr|handshake)\b`), nodes)
			}
		}
	}, 3*time.Minute, 5*time.Second).Should(Succeed())
}

// primaryPod returns a pod of the named CR that is a primary.
func primaryPod(name, pw string, pods int) string { //nolint:unparam // every cluster the specs use has six pods, for now
	for i := 0; i < pods; i++ {
		pod := fmt.Sprintf("%s-%d", name, i)
		out, err := valkeyCLI(pod, pw, "", "role")
		Expect(err).NotTo(HaveOccurred(), out)
		if strings.HasPrefix(out, "master") {
			return pod
		}
	}
	Fail("no primary found")
	return ""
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

// imagesBuilt is set once this run has built and loaded the images: the suites
// share them.
var imagesBuilt bool

// buildImages builds the operator, sidecar and valkey images, and loads them
// into the cluster.
func buildImages() {
	if imagesBuilt {
		return
	}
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
		// The Valkey image is built from source, which takes minutes: CI
		// builds it beforehand from cached layers.
		if os.Getenv("E2E_SKIP_VALKEY_BUILD") == "" {
			cmd = exec.Command("make", "docker-build-valkey", "IMG_VALKEY="+valkeyImage) // #nosec G204
			cmd.Dir = projectDir
			_, err = utils.Run(cmd)
			Expect(err).NotTo(HaveOccurred())
		}
	}

	By("loading images into the cluster")
	for _, img := range []string{operatorImage, sidecarImage, valkeyImage} {
		Expect(utils.LoadImage(img)).To(Succeed())
	}
	imagesBuilt = true
}

// deployOperator deploys the operator under test with the kustomize manifests.
func deployOperator() {
	projectDir, err := utils.GetProjectDir()
	Expect(err).NotTo(HaveOccurred())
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
}

var _ = Describe("valkey-operator", Ordered, func() {
	BeforeAll(func() {
		buildImages()
		deployOperator()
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
		_, _ = kubectl("delete", "valkey", ephemeralName, "--ignore-not-found", "--wait=true")
		_, _ = kubectl("delete", "valkey", standaloneName, "--ignore-not-found", "--wait=true")
		_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+standaloneName, "--ignore-not-found")
		_, _ = kubectl("delete", "valkey", haName, "--ignore-not-found", "--wait=true")
		_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+haName, "--ignore-not-found")
		_, _ = kubectl("delete", "valkey", failoverName, "--ignore-not-found", "--wait=true")
		_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+failoverName, "--ignore-not-found")
		_, _ = kubectl("delete", "valkey", tlsName, "--ignore-not-found", "--wait=true")
		_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+tlsName, "--ignore-not-found")
		// cert-manager leaves the Secrets it issued behind.
		_, _ = kubectl("delete", "secret", tlsName+"-tls", tlsName+"-proxy-tls", tlsName+"-operator-client", tlsIssuer, "--ignore-not-found")
		_, _ = kubectl("delete", "issuer", tlsIssuer, "e2e-selfsigned", "--ignore-not-found")
		_, _ = kubectl("delete", "certificate", tlsIssuer, "--ignore-not-found")
		_, _ = kubectl("delete", "valkeyscheduledbackup", backupSchedule, "--ignore-not-found", "--wait=true")
		_, _ = kubectl("delete", "valkeybackup", "--all", "--ignore-not-found", "--wait=true")
		for _, name := range []string{backupSource, backupRestored} {
			_, _ = kubectl("delete", "valkey", name, "--ignore-not-found", "--wait=true")
			_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+name, "--ignore-not-found")
		}
		_, _ = kubectl("delete", "deployment,service,secret", s3Name, "--ignore-not-found")
		_, _ = kubectl("delete", "ns", namespace, "--ignore-not-found")
		if installedCertManager {
			utils.UninstallCertManager()
		}
	})

	It("applies its own CRD at startup", Label("pr", "shard1", "shard2", "shard3"), func() {
		crd, err := kubectl("get", "crd", "valkeys.hyperspike.io", "-o",
			`jsonpath={.metadata.annotations.hyperspike\.io/operator-version} {.metadata.managedFields[*].manager}`)
		Expect(err).NotTo(HaveOccurred())
		f := strings.Fields(crd)
		Expect(f).NotTo(BeEmpty())
		Expect(f[1:]).To(ContainElement("valkey-operator"))
	})

	It("forms a cluster from an unlabeled CR", Label("pr", "shard1"), func() {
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
		expectNodeStatus(clusterName, 3, 0, false)

		writeKeys(clusterName, password())
		expectAllKeys(password())
	})

	It("reports its status through observedGeneration and conditions", Label("pr", "shard1"), func() {
		gen, err := kubectl("get", "valkey", clusterName, "-o", "jsonpath={.metadata.generation}")
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			out, err := kubectl("get", "valkey", clusterName, "-o", `jsonpath={.status.observedGeneration} `+
				`{.status.conditions[?(@.type=="Ready")].status} `+
				`{.status.conditions[?(@.type=="Available")].status} `+
				`{.status.conditions[?(@.type=="Progressing")].status} `+
				`{.status.conditions[?(@.type=="Degraded")].status}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(strings.Fields(out)).To(Equal([]string{gen, "True", "True", "False", "False"}), out)
		}, 2*time.Minute, 5*time.Second).Should(Succeed())
		_, err = kubectl("wait", "valkey/"+clusterName, "--for=condition=Ready", "--timeout=10s")
		Expect(err).NotTo(HaveOccurred())
	})

	// The operator writes the status only when it changes, its own status
	// writes don't reconcile it again, and it doesn't rewrite children that
	// already match: a settled cluster's objects keep their resourceVersions.
	It("leaves a settled cluster's objects alone", Label("pr", "shard1"), func() {
		rvs := func() string {
			var b strings.Builder
			for _, obj := range []string{"valkey/" + clusterName, "service/" + clusterName, "configmap/" + clusterName,
				"secret/" + clusterName + ".auth-conf", "sts/" + clusterName, "pdb/" + clusterName} {
				rv, err := kubectl("get", obj, "-o", "jsonpath={.metadata.resourceVersion}")
				Expect(err).NotTo(HaveOccurred(), obj)
				fmt.Fprintf(&b, "%s=%s ", obj, rv)
			}
			return b.String()
		}
		// An annotation is a trigger the watch keeps: the reconcile it starts
		// must settle again.
		_, err := kubectl("annotate", "valkey", clusterName, "e2e.hyperspike.io/poke="+strconv.FormatInt(time.Now().UnixNano(), 10), "--overwrite")
		Expect(err).NotTo(HaveOccurred())
		time.Sleep(20 * time.Second)
		before := rvs()
		Consistently(rvs, 30*time.Second, 5*time.Second).Should(Equal(before))
	})

	It("repairs a deleted child at once", Label("pr", "shard1"), func() {
		uid, err := kubectl("get", "service", clusterName, "-o", "jsonpath={.metadata.uid}")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("delete", "service", clusterName, "--wait=true")
		Expect(err).NotTo(HaveOccurred())
		// Well within the 5-minute periodic reconcile: the watch on the
		// Service brings it back.
		Eventually(func(g Gomega) {
			now, err := kubectl("get", "service", clusterName, "-o", "jsonpath={.metadata.uid}")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(now).NotTo(BeEmpty())
			g.Expect(now).NotTo(Equal(uid))
		}, 30*time.Second, 2*time.Second).Should(Succeed())
	})

	It("keeps the password off the server's command line", Label("pr", "shard1"), func() {
		pw := password()
		cmd, err := kubectl("get", "sts", clusterName, "-o", "jsonpath={.spec.template.spec.containers[0].command}")
		Expect(err).NotTo(HaveOccurred())
		Expect(cmd).To(ContainSubstring("/valkey/auth/auth.conf"))
		Expect(cmd).NotTo(ContainSubstring("PASSWORD"))
		out, err := kubectl("exec", clusterName+"-0", "-c", "valkey", "--", "cat", "/proc/1/cmdline")
		Expect(err).NotTo(HaveOccurred())
		Expect(out).NotTo(ContainSubstring(pw))
	})

	It("keeps every key when scaling up", Label("pr", "shard1"), func() {
		scaleTo(4)
		expectAllKeys(password())
		scaleTo(5)
		expectAllKeys(password())
		expectNodeStatus(clusterName, 5, 0, false)
	})

	It("keeps every key when scaling down", Label("pr", "shard1"), func() {
		scaleTo(3)
		expectAllKeys(password())
		expectNodeStatus(clusterName, 3, 0, false)
	})

	It("rolls a cluster without replicas through surge pods", Label("pr", "shard1"), func() {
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

	It("starts a surge rollout over once a bad image is corrected", Label("pr", "shard1"), func() {
		pw := password()
		startWriter(clusterName, pw)
		// The surge pods take the new image first.
		before := breakImage(clusterName, clusterName+"-surge-0")
		repairImage(clusterName)
		waitForRollout(clusterName, before, 3)
		Eventually(func() error {
			_, err := kubectl("get", "sts", clusterName+"-surge")
			return err
		}, 10*time.Minute, 5*time.Second).Should(HaveOccurred())
		waitForCluster(3)
		expectClusterNodes(clusterName, pw, 3)
		checkWrites(clusterName, pw)
		expectAllKeys(pw)
	})

	It("resumes a surge rollout after the operator restarts", Label("pr", "shard1"), func() {
		pw := password()
		startWriter(clusterName, pw)
		watch := watchPrimaries(clusterName, pw, 3)

		By("changing the config again, which rolls every pod through surge pods")
		before, err := kubectl("get", "sts", clusterName, "-o", "jsonpath={.status.currentRevision}")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("patch", "valkey", clusterName, "--type", "merge",
			"-p", `{"spec":{"extraConfig":"# e2e surge rollout, restarted\n"}}`)
		Expect(err).NotTo(HaveOccurred())
		// Every shard is on its surge pod and the main pods are being rolled.
		waitForPartitionBelow(clusterName, before, 3)
		restartOperator()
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
		expectClusterNodes(clusterName, pw, 3)

		// Each shard fails over to its surge pod and back exactly once.
		expectFailovers(watch.Stop(), 3, 2)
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
		nodes, err := getNodeStatus(clusterName)
		Expect(err).NotTo(HaveOccurred())
		Expect(nodes).To(BeEmpty(), "a hibernated Valkey reports no nodes")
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
		expectNodeStatus(clusterName, 3, 0, false)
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
		expectNodeStatus(standaloneName, 1, 0, true)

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

	It("fails a primary with replicas over through Sentinel, behind HAProxy", Label("pr", "shard3"), func() {
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  standalone: true
  replicas: 2
  volumePermissions: true
  prometheus: true
  sentinel:
    downAfterMilliseconds: 5000
`, haName))).To(Succeed())
		waitForReady(haName, 3)
		Eventually(func(g Gomega) {
			out, err := kubectl("get", "sts", haName+"-sentinel", "-o", "jsonpath={.status.readyReplicas}")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).To(Equal("3"))
			out, err = kubectl("get", "deploy", haName+"-haproxy", "-o", "jsonpath={.status.readyReplicas}")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).To(Equal("2"))
		}, 5*time.Minute, 5*time.Second).Should(Succeed())
		expectNodeStatus(haName, 1, 2, true)
		pw := crPassword(haName)

		// Every command runs in a server's pod, which has valkey-cli, and
		// reaches the Valkey through its Services, as a client would.
		via := func(host string, port int, args ...string) (string, error) {
			pod := readyPod(haName)
			return valkeyCLI(pod, pw, "", append([]string{"-h", host, "-p", strconv.Itoa(port)}, args...)...)
		}
		// named asks the Sentinels which server they name primary. Call it
		// inside an Eventually: the Sentinel Service can lag its pods'
		// readiness, so a query right after they come up may be refused.
		named := func(g Gomega) string {
			out, err := via(haName+"-sentinel", 26379, "SENTINEL", "get-master-addr-by-name", "mymaster")
			g.Expect(err).NotTo(HaveOccurred(), out)
			host, _, _ := strings.Cut(strings.TrimSpace(out), ".")
			return host
		}
		primary := func() string {
			nodes, err := getNodeStatus(haName)
			Expect(err).NotTo(HaveOccurred())
			for _, n := range nodes {
				if n.Role == "primary" {
					return n.Name
				}
			}
			return ""
		}
		write := func(prefix string) {
			var b strings.Builder
			for i := 1; i <= 100; i++ {
				fmt.Fprintf(&b, "SET %s:%d %d\n", prefix, i, i)
			}
			Eventually(func(g Gomega) {
				out, err := valkeyCLI(readyPod(haName), pw, b.String(), "-h", haName)
				g.Expect(err).NotTo(HaveOccurred(), out)
				g.Expect(out).NotTo(ContainSubstring("READONLY"))
				g.Expect(strings.Count(out, "OK")).To(Equal(100), out)
			}, 2*time.Minute, 2*time.Second).Should(Succeed())
		}
		expectKeys := func(prefixes ...string) {
			Eventually(func(g Gomega) {
				out, err := via(haName, 6379, "DBSIZE")
				g.Expect(err).NotTo(HaveOccurred(), out)
				g.Expect(strings.TrimSpace(out)).To(Equal(strconv.Itoa(100 * len(prefixes))))
				for _, p := range prefixes {
					out, err = via(haName, 6379, "GET", p+":100")
					g.Expect(err).NotTo(HaveOccurred(), out)
					g.Expect(strings.TrimSpace(out)).To(Equal("100"))
				}
			}, 2*time.Minute, 2*time.Second).Should(Succeed())
		}
		waitForFailover := func(from string) string {
			var to string
			Eventually(func(g Gomega) {
				to = named(g)
				g.Expect(to).NotTo(Equal(from))
				g.Expect(to).To(HavePrefix(haName + "-"))
			}, 3*time.Minute, 2*time.Second).Should(Succeed())
			// A failover the Sentinels make while the pods all stay up
			// raises no Kubernetes event, so it reaches status.nodes only at
			// the operator's next look: the periodic one is nodeStatusRefresh
			// (5m) away, so poke the Valkey for one.
			Eventually(func() string {
				_, err := kubectl("annotate", "valkey", haName, "--overwrite",
					fmt.Sprintf("e2e.hyperspike.io/poke=%d", time.Now().UnixNano()))
				Expect(err).NotTo(HaveOccurred())
				return primary()
			}, 2*time.Minute, 5*time.Second).Should(Equal(to))
			waitForReady(haName, 3)
			expectNodeStatus(haName, 1, 2, true)
			Expect(primary()).To(Equal(to))
			return to
		}

		By("serving reads and writes through HAProxy, and the primary through Sentinel")
		first := primary()
		Eventually(named, time.Minute, 2*time.Second).Should(Equal(first))
		write("a")
		expectKeys("a")
		out, err := via(haName, 6379, "ROLE")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(HavePrefix("master"))

		By("delivering a PUBLISH to a subscriber, both through HAProxy")
		sub := exec.Command("kubectl", "exec", readyPod(haName), "-c", "valkey", "--",
			"timeout", "20", "valkey-cli", "-a", pw, "--no-auth-warning", "-h", haName, "SUBSCRIBE", "e2e-channel") // #nosec G204
		var subOut strings.Builder
		sub.Stdout = &subOut
		Expect(sub.Start()).To(Succeed())
		Eventually(func(g Gomega) {
			out, err := via(haName, 6379, "PUBLISH", "e2e-channel", "hello")
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(strings.TrimSpace(out)).To(Equal("1"))
		}, 15*time.Second, time.Second).Should(Succeed())
		_ = sub.Wait()
		Expect(subOut.String()).To(ContainSubstring("hello"))

		By("failing the primary over when its pod is deleted")
		_, err = kubectl("delete", "pod", first, "--wait=false")
		Expect(err).NotTo(HaveOccurred())
		second := waitForFailover(first)
		write("b")
		expectKeys("a", "b")

		By("failing the primary over when its server crashes, and holding it back until a replica took over")
		out, _ = valkeyCLI(second, pw, "", "SHUTDOWN", "NOSAVE")
		Expect(out).NotTo(ContainSubstring("ERR"))
		third := waitForFailover(second)
		Expect(third).NotTo(Equal(second))
		logs, err := kubectl("logs", second, "-c", "valkey")
		Expect(err).NotTo(HaveOccurred())
		Expect(logs).To(ContainSubstring("starting as a replica of " + third))
		write("c")
		expectKeys("a", "b", "c")

		By("reading from a replica through the replicas Service, which refuses writes")
		Eventually(func(g Gomega) {
			out, err := via(haName+"-replicas", 6379, "ROLE")
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(out).To(HavePrefix("slave"))
			out, err = via(haName+"-replicas", 6379, "GET", "c:100")
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(strings.TrimSpace(out)).To(Equal("100"))
		}, time.Minute, 2*time.Second).Should(Succeed())
		out, _ = via(haName+"-replicas", 6379, "SET", "x", "y")
		Expect(out).To(ContainSubstring("READONLY"))

		By("serving the Sentinels' and HAProxy's metrics")
		metrics := func(component, want string) {
			Eventually(func(g Gomega) {
				ip, err := kubectl("get", "pods", "-l", "app.kubernetes.io/instance="+haName+",app.kubernetes.io/component="+component,
					"-o", "jsonpath={.items[0].status.podIP}")
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(ip).NotTo(BeEmpty())
				out, err := kubectl("exec", readyPod(haName), "-c", "valkey", "--", "wget", "-qO-", "http://"+ip+":9121/metrics")
				g.Expect(err).NotTo(HaveOccurred(), out)
				g.Expect(out).To(ContainSubstring(want))
			}, time.Minute, 5*time.Second).Should(Succeed())
		}
		metrics("valkey-sentinel", "redis_sentinel_masters 1")
		metrics("valkey-sentinel", `redis_sentinel_master_status{master_address="`+third+".")
		metrics("valkey-haproxy", "haproxy_backend_active_servers")

		By("waking from hibernation with the primary it had, not the first pod")
		before := primary()
		if before == haName+"-0" {
			out, err := via(haName+"-sentinel", 26379, "SENTINEL", "FAILOVER", "mymaster")
			Expect(err).NotTo(HaveOccurred(), out)
			before = waitForFailover(before)
		}
		_, err = kubectl("annotate", "valkey", haName, "hyperspike.io/hibernation=on", "--overwrite")
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			cond, err := kubectl("get", "valkey", haName, "-o", `jsonpath={.status.conditions[?(@.type=="Hibernated")].status}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(cond).To(Equal("True"))
		}, 5*time.Minute, 5*time.Second).Should(Succeed())
		recorded, err := kubectl("get", "configmap", haName+"-sentinel-state", "-o", "jsonpath={.data.primary}")
		Expect(err).NotTo(HaveOccurred())
		Expect(recorded).To(HavePrefix(before + "."))
		_, err = kubectl("annotate", "valkey", haName, "hyperspike.io/hibernation-")
		Expect(err).NotTo(HaveOccurred())
		waitForReady(haName, 3)
		expectNodeStatus(haName, 1, 2, true)
		Expect(primary()).To(Equal(before))
		Eventually(named, time.Minute, 2*time.Second).Should(Equal(before))
		expectKeys("a", "b", "c")
		Expect(eventReasons(haName)).NotTo(ContainSubstring("SentinelReset"))
	})

	It("fails a standalone primary with replicas over, without Sentinel", Label("pr", "shard2"), func() {
		DeferCleanup(dumpOnFailure, failoverName, 3)
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  standalone: true
  replicas: 2
  volumePermissions: true
`, failoverName))).To(Succeed())
		waitForReady(failoverName, 3)
		expectNodeStatus(failoverName, 1, 2, true)
		pw := crPassword(failoverName)

		// Every command runs in a server's pod, which has valkey-cli, and
		// reaches the Valkey through its Services, as a client would.
		via := func(host string, args ...string) (string, error) {
			return valkeyCLI(readyPod(failoverName), pw, "", append([]string{"-h", host}, args...)...)
		}
		primary := func() string {
			nodes, err := getNodeStatus(failoverName)
			Expect(err).NotTo(HaveOccurred())
			for _, n := range nodes {
				if n.Role == "primary" {
					return n.Name
				}
			}
			return ""
		}
		labelled := func(g Gomega) string {
			out, err := kubectl("get", "pods", "-l", "app.kubernetes.io/instance="+failoverName+",hyperspike.io/role=primary",
				"-o", "jsonpath={.items[*].metadata.name}")
			g.Expect(err).NotTo(HaveOccurred())
			return out
		}
		write := func(prefix string) {
			var b strings.Builder
			for i := 1; i <= 100; i++ {
				fmt.Fprintf(&b, "SET %s:%d %d\n", prefix, i, i)
			}
			Eventually(func(g Gomega) {
				out, err := valkeyCLI(readyPod(failoverName), pw, b.String(), "-h", failoverName)
				g.Expect(err).NotTo(HaveOccurred(), out)
				g.Expect(out).NotTo(ContainSubstring("READONLY"))
				g.Expect(strings.Count(out, "OK")).To(Equal(100), out)
			}, 2*time.Minute, 2*time.Second).Should(Succeed())
		}
		expectKeys := func(prefixes ...string) {
			Eventually(func(g Gomega) {
				out, err := via(failoverName, "DBSIZE")
				g.Expect(err).NotTo(HaveOccurred(), out)
				g.Expect(strings.TrimSpace(out)).To(Equal(strconv.Itoa(100 * len(prefixes))))
				for _, p := range prefixes {
					out, err = via(failoverName, "GET", p+":100")
					g.Expect(err).NotTo(HaveOccurred(), out)
					g.Expect(strings.TrimSpace(out)).To(Equal("100"))
				}
			}, 2*time.Minute, 2*time.Second).Should(Succeed())
		}
		waitForFailover := func(from string) string {
			var to string
			Eventually(func(g Gomega) {
				to = labelled(g)
				g.Expect(to).NotTo(Equal(from))
				g.Expect(to).To(HavePrefix(failoverName + "-"))
				g.Expect(strings.Fields(to)).To(HaveLen(1))
			}, 3*time.Minute, 2*time.Second).Should(Succeed())
			waitForReady(failoverName, 3)
			expectNodeStatus(failoverName, 1, 2, true)
			Eventually(primary, 2*time.Minute, 5*time.Second).Should(Equal(to))
			return to
		}

		By("serving reads and writes through the Service, which reaches the primary")
		first := primary()
		Eventually(labelled, time.Minute, 2*time.Second).Should(Equal(first))
		write("a")
		expectKeys("a")
		out, err := via(failoverName, "ROLE")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(HavePrefix("master"))

		By("delivering a PUBLISH to a subscriber, both through the Service")
		sub := exec.Command("kubectl", "exec", readyPod(failoverName), "-c", "valkey", "--",
			"timeout", "20", "valkey-cli", "-a", pw, "--no-auth-warning", "-h", failoverName, "SUBSCRIBE", "e2e-channel") // #nosec G204
		var subOut strings.Builder
		sub.Stdout = &subOut
		Expect(sub.Start()).To(Succeed())
		Eventually(func(g Gomega) {
			out, err := via(failoverName, "PUBLISH", "e2e-channel", "hello")
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(strings.TrimSpace(out)).To(Equal("1"))
		}, 15*time.Second, time.Second).Should(Succeed())
		_ = sub.Wait()
		Expect(subOut.String()).To(ContainSubstring("hello"))

		By("reading from a replica through the replicas Service, which refuses writes")
		Eventually(func(g Gomega) {
			out, err := via(failoverName+"-replicas", "ROLE")
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(out).To(HavePrefix("slave"))
			out, err = via(failoverName+"-replicas", "GET", "a:100")
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(strings.TrimSpace(out)).To(Equal("100"))
		}, time.Minute, 2*time.Second).Should(Succeed())
		out, _ = via(failoverName+"-replicas", "SET", "x", "y")
		Expect(out).To(ContainSubstring("READONLY"))

		By("handing the primary over to a replica when its pod is deleted")
		_, err = kubectl("delete", "pod", first, "--wait=false")
		Expect(err).NotTo(HaveOccurred())
		second := waitForFailover(first)
		Expect(eventReasons(failoverName)).To(ContainSubstring("PrimaryChanged"))
		write("b")
		expectKeys("a", "b")

		By("promoting a replica when the primary's server crashes, and holding it back until then")
		out, _ = valkeyCLI(second, pw, "", "SHUTDOWN", "NOSAVE")
		Expect(out).NotTo(ContainSubstring("ERR"))
		third := waitForFailover(second)
		logs, err := kubectl("logs", second, "-c", "valkey")
		Expect(err).NotTo(HaveOccurred())
		Expect(logs).To(ContainSubstring("waiting up to"))
		Expect(logs).To(ContainSubstring("starting as a replica of " + third))
		write("c")
		// Nothing written to the crashed primary since its last snapshot
		// is lost: its replicas didn't resync from it.
		expectKeys("a", "b", "c")

		By("waking from hibernation with the primary it had")
		before := primary()
		_, err = kubectl("annotate", "valkey", failoverName, "hyperspike.io/hibernation=on", "--overwrite")
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			cond, err := kubectl("get", "valkey", failoverName, "-o", `jsonpath={.status.conditions[?(@.type=="Hibernated")].status}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(cond).To(Equal("True"))
		}, 5*time.Minute, 5*time.Second).Should(Succeed())
		recorded, err := kubectl("get", "configmap", failoverName+"-primary-state", "-o", "jsonpath={.data.primary}")
		Expect(err).NotTo(HaveOccurred())
		Expect(recorded).To(HavePrefix(before + "."))
		_, err = kubectl("annotate", "valkey", failoverName, "hyperspike.io/hibernation-")
		Expect(err).NotTo(HaveOccurred())
		waitForReady(failoverName, 3)
		expectNodeStatus(failoverName, 1, 2, true)
		Expect(primary()).To(Equal(before))
		Eventually(labelled, time.Minute, 2*time.Second).Should(Equal(before))
		expectKeys("a", "b", "c")
	})

	It("rolls a cluster with replicas without failing writes", Label("pr", "shard2"), func() {
		DeferCleanup(dumpOnFailure, rolloutName, 6)
		manifest := fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  replicas: 1
  volumePermissions: true
  prometheus: true
  primaryPlacement: Any
`, rolloutName)
		apply := exec.Command("kubectl", "apply", "-f", "-")
		apply.Stdin = strings.NewReader(manifest)
		_, err := utils.Run(apply)
		Expect(err).NotTo(HaveOccurred())
		waitForReady(rolloutName, 6)
		expectNodeStatus(rolloutName, 3, 3, false)

		enc, err := kubectl("get", "secret", rolloutName, "-o", "jsonpath={.data.password}")
		Expect(err).NotTo(HaveOccurred())
		pwBytes, err := base64.StdEncoding.DecodeString(enc)
		Expect(err).NotTo(HaveOccurred())
		pw := string(pwBytes)

		By("running the operator, the replicas and the exporter as their own users")
		primary0 := primaryPod(rolloutName, pw, 6)
		Eventually(func(g Gomega) {
			out, err := valkeyCLI(primary0, pw, "", "client", "list", "type", "replica")
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(out).To(ContainSubstring("user=_replication"))
			metrics, err := kubectl("get", "--raw", "/api/v1/namespaces/default/pods/"+primary0+":9121/proxy/metrics")
			g.Expect(err).NotTo(HaveOccurred(), metrics)
			g.Expect(metrics).To(MatchRegexp(`(?m)^redis_up 1$`))
			g.Expect(metrics).To(MatchRegexp(`(?m)^redis_exporter_last_scrape_error\{err=""\} 0$`))
		}, 2*time.Minute, 2*time.Second).Should(Succeed())

		startWriter(rolloutName, pw)

		By("changing the config, which rolls every pod")
		before, err := kubectl("get", "sts", rolloutName, "-o", "jsonpath={.status.currentRevision}")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("patch", "valkey", rolloutName, "--type", "merge",
			"-p", `{"spec":{"extraConfig":"# e2e rollout\nmaxmemory-policy noeviction\n"}}`)
		Expect(err).NotTo(HaveOccurred())
		waitForRollout(rolloutName, before, 6)
		waitForReady(rolloutName, 6)

		By("changing a live setting, which rolls nothing")
		rolled, err := kubectl("get", "sts", rolloutName, "-o", "jsonpath={.status.updateRevision}")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("patch", "valkey", rolloutName, "--type", "merge",
			"-p", `{"spec":{"extraConfig":"# e2e rollout\nmaxmemory-policy allkeys-lru\n"}}`)
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			for i := 0; i < 6; i++ {
				out, err := valkeyCLI(fmt.Sprintf("%s-%d", rolloutName, i), pw, "", "config", "get", "maxmemory-policy")
				g.Expect(err).NotTo(HaveOccurred(), out)
				g.Expect(out).To(ContainSubstring("allkeys-lru"))
			}
			cond, err := kubectl("get", "valkey", rolloutName, "-o",
				`jsonpath={.status.conditions[?(@.type=="ConfigApplied")].status}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(cond).To(Equal("True"))
		}, 2*time.Minute, 2*time.Second).Should(Succeed())
		rev, err := kubectl("get", "sts", rolloutName, "-o", "jsonpath={.status.updateRevision}")
		Expect(err).NotTo(HaveOccurred())
		Expect(rev).To(Equal(rolled), "a live setting rolled the pods")

		By("changing live settings by hand, which the operator reports, and sets back where extraConfig has them")
		declared, undeclared := rolloutName+"-1", rolloutName+"-2"
		out, err := valkeyCLI(declared, pw, "", "config", "set", "maxmemory-policy", "volatile-lru")
		Expect(err).NotTo(HaveOccurred(), out)
		out, err = valkeyCLI(undeclared, pw, "", "config", "set", "hz", "50")
		Expect(err).NotTo(HaveOccurred(), out)
		poke := func() {
			_, err := kubectl("annotate", "valkey", rolloutName, "--overwrite",
				fmt.Sprintf("e2e.hyperspike.io/poke=%d", time.Now().UnixNano()))
			Expect(err).NotTo(HaveOccurred())
		}
		poke()
		Eventually(func(g Gomega) {
			out, err := valkeyCLI(declared, pw, "", "config", "get", "maxmemory-policy")
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(out).To(ContainSubstring("allkeys-lru"), "the declared value wasn't set back")
			drift, err := kubectl("get", "valkey", rolloutName, "-o",
				`jsonpath={range .status.configDrift[*]}{.pod} {.directive} {.expected} {.live}{"\n"}{end}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(strings.TrimSpace(drift)).To(Equal(undeclared + " hz 10 50"))
			cond, err := kubectl("get", "valkey", rolloutName, "-o",
				`jsonpath={.status.conditions[?(@.type=="ConfigDrift")].reason}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(cond).To(Equal("Drifted"))
			events, err := kubectl("get", "events", "--field-selector",
				"reason=ConfigDrift,involvedObject.name="+rolloutName, "-o", "jsonpath={.items[*].message}")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(events).To(ContainSubstring(declared + `: maxmemory-policy was "volatile-lru"`))
			g.Expect(events).To(ContainSubstring(undeclared + `: hz is "50"`))
		}, 2*time.Minute, 2*time.Second).Should(Succeed())

		By("setting the undeclared value back by hand, which clears the drift")
		out, err = valkeyCLI(undeclared, pw, "", "config", "set", "hz", "10")
		Expect(err).NotTo(HaveOccurred(), out)
		poke()
		Eventually(func(g Gomega) {
			cond, err := kubectl("get", "valkey", rolloutName, "-o",
				`jsonpath={.status.conditions[?(@.type=="ConfigDrift")].status}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(cond).To(Equal("False"))
			drift, err := kubectl("get", "valkey", rolloutName, "-o", "jsonpath={.status.configDrift}")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(drift).To(BeEmpty())
		}, 2*time.Minute, 2*time.Second).Should(Succeed())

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

		By("reporting the swapped roles in status.nodes")
		expectNodeStatus(rolloutName, 3, 3, false)
		Eventually(func(g Gomega) {
			nodes, err := getNodeStatus(rolloutName)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(nodes).To(ContainElement(HaveField("Name", primary)))
			for _, n := range nodes {
				if n.Name == primary {
					g.Expect(n.Role).To(Equal("replica"), "%s handed its slots over", primary)
				}
			}
		}, 2*time.Minute, 5*time.Second).Should(Succeed())

		checkWrites(rolloutName, pw)

		By("stopping a primary's server with SIGTERM alone, which hands its slots over without preStop")
		Eventually(func(g Gomega) {
			for i := 0; i < 6; i++ {
				out, err := valkeyCLI(fmt.Sprintf("%s-%d", rolloutName, i), pw, "", "config", "get", "shutdown-on-sigterm")
				g.Expect(err).NotTo(HaveOccurred(), out)
				g.Expect(out).To(ContainSubstring("failover"))
			}
		}, 2*time.Minute, 2*time.Second).Should(Succeed())
		startWriter(rolloutName, pw)
		time.Sleep(10 * time.Second) // checkWrites wants more than 100 writes
		primary = primaryPod(rolloutName, pw, 6)
		// The server is PID 1: signalling it directly skips the preStop hook,
		// as when a mesh or a failed hook leaves only the signal.
		out, err = kubectl("exec", primary, "-c", "valkey", "--", "sh", "-c", "kill -TERM 1")
		Expect(err).NotTo(HaveOccurred(), out)
		Eventually(func(g Gomega) {
			out, err := valkeyCLI(primary, pw, "", "role")
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(out).To(HavePrefix("slave"), "%s came back as a replica", primary)
		}, 2*time.Minute, 2*time.Second).Should(Succeed())
		waitForReady(rolloutName, 6)
		checkWrites(rolloutName, pw)

		Expect(eventReasons(rolloutName)).NotTo(ContainSubstring("FailoverTimeout"))
	})

	// The pod the bad image breaks is neither Ready nor the StatefulSet
	// controller's to replace: the operator has to.
	It("goes on with a rollout once a bad image is corrected", Label("pr", "shard2"), func() {
		pw := crPassword(rolloutName)
		startWriter(rolloutName, pw)
		before := breakImage(rolloutName, rolloutName+"-5")
		repairImage(rolloutName)
		waitForRollout(rolloutName, before, 6)
		waitForReady(rolloutName, 6)
		checkWrites(rolloutName, pw)
	})

	It("hands a primary's slots over when its node is drained", func() {
		DeferCleanup(dumpOnFailure, rolloutName, 6)
		pw := crPassword(rolloutName)
		primary := primaryPod(rolloutName, pw, 6)
		host, err := kubectl("get", "pod", primary, "-o", "jsonpath={.spec.nodeName}")
		Expect(err).NotTo(HaveOccurred())
		host = strings.TrimSpace(host)
		Expect(host).NotTo(BeEmpty())
		startWriter(rolloutName, pw)

		By(fmt.Sprintf("draining %s of %s, outside a rollout", host, primary))
		// Only the primary is evicted: the drain goes through the eviction
		// API and the PodDisruptionBudget like any other, and the cordon
		// keeps the pod off the node until it is lifted.
		defer func() { _, _ = kubectl("uncordon", host) }()
		out, err := kubectl("drain", host, "--pod-selector=statefulset.kubernetes.io/pod-name="+primary,
			"--ignore-daemonsets", "--delete-emptydir-data", "--timeout=3m")
		Expect(err).NotTo(HaveOccurred(), out)

		By("serving every slot from the remaining pods while it is gone")
		Eventually(func(g Gomega) {
			info, err := valkeyCLI(fmt.Sprintf("%s-%d", rolloutName, (podIndex(primary)+1)%6), pw, "", "cluster", "info")
			g.Expect(err).NotTo(HaveOccurred(), info)
			g.Expect(info).To(ContainSubstring("cluster_state:ok"))
		}, time.Minute, 2*time.Second).Should(Succeed())
		_, err = kubectl("uncordon", host)
		Expect(err).NotTo(HaveOccurred())
		waitForReady(rolloutName, 6)

		By("bringing the old primary back as a replica")
		out, err = valkeyCLI(primary, pw, "", "role")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(HavePrefix("slave"))

		// A primary stopped without a handover fails its shard's writes for
		// the whole cluster-node-timeout.
		checkWrites(rolloutName, pw)
		Expect(eventReasons(primary)).NotTo(ContainSubstring("FailedPreStopHook"))
	})

	It("rolls a cluster with replicas through surge pods when asked to", func() {
		pw := crPassword(rolloutName)
		startWriter(rolloutName, pw)

		By("turning surge on and changing the config")
		before, err := kubectl("get", "sts", rolloutName, "-o", "jsonpath={.status.currentRevision}")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("patch", "valkey", rolloutName, "--type", "merge",
			"-p", `{"spec":{"rollout":{"surge":true},"extraConfig":"# e2e replica surge rollout\n"}}`)
		Expect(err).NotTo(HaveOccurred())

		By("starting one surge replica per shard before any pod is replaced")
		Eventually(func(g Gomega) {
			replicas, err := kubectl("get", "sts", rolloutName+"-surge", "-o", "jsonpath={.spec.replicas}")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(replicas).To(Equal("3"))
		}, 5*time.Minute, 2*time.Second).Should(Succeed())
		Eventually(func(g Gomega) {
			nodes, err := valkeyCLI(rolloutName+"-0", pw, "", "cluster", "nodes")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(utils.GetNonEmptyLines(nodes)).To(HaveLen(9), nodes)
			// Each shard has its primary, its replica and a surge replica.
			g.Expect(strings.Count(nodes, "slave")).To(Equal(6), nodes)
		}, 5*time.Minute, 2*time.Second).Should(Succeed())

		waitForRollout(rolloutName, before, 6)
		By("removing the surge pods once every pod is rolled")
		Eventually(func(g Gomega) {
			names, err := kubectl("get", "pods", "-l",
				"app.kubernetes.io/component=valkey-surge,app.kubernetes.io/instance="+rolloutName, "-o", "name")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(utils.GetNonEmptyLines(names)).To(BeEmpty())
		}, 10*time.Minute, 5*time.Second).Should(Succeed())
		waitForReady(rolloutName, 6)
		expectClusterNodes(rolloutName, pw, 6)

		checkWrites(rolloutName, pw)
		Expect(eventReasons(rolloutName)).NotTo(ContainSubstring("FailoverTimeout"))
	})

	It("rolls a cluster with replicas on emptyDir through an operator restart", func() {
		// The PVC-backed CRs are done with; their pods would only crowd the node.
		_, _ = kubectl("delete", "valkey", rolloutName, "--ignore-not-found", "--wait=true")
		manifest := fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  replicas: 1
  emptyDir: {}
  # The test counts the rollout's own failovers.
  primaryPlacement: Any
`, ephemeralName)
		Expect(apply(manifest)).To(Succeed())
		waitForReady(ephemeralName, 6)
		pw := crPassword(ephemeralName)
		startWriter(ephemeralName, pw)
		watch := watchPrimaries(ephemeralName, pw, 6)

		By("changing the config, which rolls every pod")
		before, err := kubectl("get", "sts", ephemeralName, "-o", "jsonpath={.status.currentRevision}")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("patch", "valkey", ephemeralName, "--type", "merge",
			"-p", `{"spec":{"extraConfig":"# e2e emptyDir rollout\n"}}`)
		Expect(err).NotTo(HaveOccurred())
		// The replicas came back empty and resynced; the primaries are next.
		waitForPartitionBelow(ephemeralName, before, 4)
		restartOperator()
		waitForRollout(ephemeralName, before, 6)
		waitForReady(ephemeralName, 6)
		expectClusterNodes(ephemeralName, pw, 6)

		// A shard is handed over once when its primary is on a low ordinal
		// (its replica is rolled first), twice when it is on a high one.
		expectFailoversAtMost(watch.Stop(), 3, 2)
		checkWrites(ephemeralName, pw)
		Expect(eventReasons(ephemeralName)).NotTo(ContainSubstring("FailoverTimeout"))
		_, _ = kubectl("delete", "valkey", ephemeralName, "--ignore-not-found", "--wait=true")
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

		By("logging clients in by their certificate's CN")
		// Optional: the proxy presents no certificate.
		rolled, err := kubectl("get", "sts", tlsName, "-o", "jsonpath={.status.currentRevision}")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("patch", "valkey", tlsName, "--type", "merge",
			"-p", `{"spec":{"tlsClientAuth":{"mode":"Optional","userFrom":"CN"}}}`)
		Expect(err).NotTo(HaveOccurred())
		waitForRollout(tlsName, rolled, 3)
		waitForReady(tlsName, 3)
		Expect(apply(fmt.Sprintf(`apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: %[1]s-app
  namespace: default
spec:
  commonName: appuser
  secretName: %[1]s-app
  usages: [digital signature, key encipherment, client auth]
  issuerRef:
    name: %[2]s
    kind: Issuer
`, tlsName, tlsIssuer))).To(Succeed())
		DeferCleanup(func() { _, _ = kubectl("delete", "certificate,secret", tlsName+"-app", "--ignore-not-found") })
		_, err = kubectl("wait", "certificate", tlsName+"-app", "--for=condition=Ready", "--timeout=2m")
		Expect(err).NotTo(HaveOccurred())
		cli := func(pod string, args ...string) (string, error) {
			return kubectl(append([]string{"exec", pod, "-c", "valkey", "--", "valkey-cli", "--tls",
				"--cacert", "/etc/valkey/certs/ca.crt"}, args...)...)
		}
		for _, pod := range pods {
			out, err := cli(pod, "-a", string(pw), "--no-auth-warning", "acl", "setuser", "appuser", "on", "nopass", "~*", "+@all")
			Expect(err).NotTo(HaveOccurred(), out)
			for _, f := range []string{"tls.crt", "tls.key"} {
				data, err := kubectl("get", "secret", tlsName+"-app", "-o", "jsonpath={.data."+strings.ReplaceAll(f, ".", `\.`)+"}")
				Expect(err).NotTo(HaveOccurred())
				pem, err := base64.StdEncoding.DecodeString(data)
				Expect(err).NotTo(HaveOccurred())
				cp := exec.Command("kubectl", "exec", "-i", pod, "-c", "valkey", "--", "sh", "-c", "cat > /tmp/app-"+f)
				cp.Stdin = strings.NewReader(string(pem))
				out, err := cp.CombinedOutput()
				Expect(err).NotTo(HaveOccurred(), string(out))
			}
		}
		// Without the container's REDISCLI_AUTH, which would log in as
		// default after the handshake.
		anonymous := func(pod string, args ...string) (string, error) {
			return kubectl(append([]string{"exec", pod, "-c", "valkey", "--", "env", "-u", "REDISCLI_AUTH",
				"valkey-cli", "--tls", "--cacert", "/etc/valkey/certs/ca.crt"}, args...)...)
		}
		out, err = anonymous(pods[0], "--cert", "/tmp/app-tls.crt", "--key", "/tmp/app-tls.key", "acl", "whoami")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(strings.TrimSpace(out)).To(Equal("appuser"))
		out, _ = anonymous(pods[0], "acl", "whoami")
		Expect(out).To(ContainSubstring("NOAUTH"), "a client without a certificate or a password got in")
		// The operator reaches every node, presenting its own client
		// certificate: the nodes refuse a handshake with one they don't
		// trust, even in Optional mode.
		Eventually(func(g Gomega) {
			out, err := kubectl("get", "valkey", tlsName, "-o",
				`jsonpath={range .status.nodes[*]}{.name}={.reachable} {end}`)
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(strings.Fields(out)).To(HaveLen(len(pods)), out)
			g.Expect(out).NotTo(ContainSubstring("=false"), out)
		}, 2*time.Minute, 5*time.Second).Should(Succeed())
	})

	It("rotates the password on a running cluster", func() {
		const name = rotateName
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  replicas: 1
  volumePermissions: true
`, name))).To(Succeed())
		DeferCleanup(func() {
			_, _ = kubectl("delete", "valkey", name, "--ignore-not-found", "--wait=true")
			_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+name, "--ignore-not-found")
		})
		waitForReady(name, 6)
		expectNodeStatus(name, 3, 3, false)
		oldPw := crPassword(name)

		By("writing keys with the old password")
		var b strings.Builder
		for i := 1; i <= 200; i++ {
			fmt.Fprintf(&b, "SET rot:%d %d\n", i, i)
		}
		out, err := valkeyCLI(name+"-0", oldPw, b.String())
		Expect(err).NotTo(HaveOccurred(), out)

		before, err := kubectl("get", "sts", name, "-o", "jsonpath={.status.currentRevision}")
		Expect(err).NotTo(HaveOccurred())
		authConf := name + ".auth-conf"
		revision := func() string {
			rev, err := kubectl("get", "secret", authConf, "-o",
				`jsonpath={.metadata.annotations.hyperspike\.io/password-revision}`)
			Expect(err).NotTo(HaveOccurred())
			return rev
		}
		Expect(revision()).To(BeEmpty(), "no rotation yet")

		By("changing the password in the Valkey's Secret")
		newPw := "rotated-" + strconv.FormatInt(time.Now().UnixNano(), 36)
		_, err = kubectl("patch", "secret", name, "--type", "merge",
			"-p", fmt.Sprintf(`{"stringData":{"password":%q}}`, newPw))
		Expect(err).NotTo(HaveOccurred())

		By("giving every pod the new password before any restarts")
		Eventually(revision, 2*time.Minute, time.Second).ShouldNot(BeEmpty())
		for i := 0; i < 6; i++ {
			pod := fmt.Sprintf("%s-%d", name, i)
			Eventually(func(g Gomega) {
				out, err := valkeyCLI(pod, newPw, "", "ping")
				g.Expect(err).NotTo(HaveOccurred(), out)
				g.Expect(out).To(ContainSubstring("PONG"), pod)
			}, 3*time.Minute, 2*time.Second).Should(Succeed())
		}

		By("rolling every pod onto the new auth.conf")
		waitForRollout(name, before, 6)
		waitForReady(name, 6)
		expectNodeStatus(name, 3, 3, false)
		Eventually(func(g Gomega) {
			prev, err := kubectl("get", "secret", authConf, "-o", `jsonpath={.data.previous-password}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(prev).To(BeEmpty(), "the old password is still kept")
		}, 2*time.Minute, 5*time.Second).Should(Succeed())
		// The pods restarted with users.acl keeping the old password too:
		// it is dropped by each node loading the file again, once the
		// kubelet has refreshed its copy, which takes up to a minute or so.
		Eventually(func(g Gomega) {
			out, err := kubectl("get", "secret", authConf, "-o",
				`jsonpath={.metadata.annotations.hyperspike\.io/acl-revision}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).NotTo(BeEmpty())
			loaded, err := kubectl("get", "valkey", name, "-o", "jsonpath={.status.aclRevision}")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(loaded).To(Equal(out), "every node runs the ACL file without the old password")
		}, 3*time.Minute, 5*time.Second).Should(Succeed())

		By("refusing the old password and serving every key with the new one")
		for i := 0; i < 6; i++ {
			pod := fmt.Sprintf("%s-%d", name, i)
			out, _ := valkeyCLI(pod, oldPw, "", "ping")
			Expect(out).NotTo(ContainSubstring("PONG"), "%s still takes the old password", pod)
			out, err := valkeyCLI(pod, newPw, "", "info", "replication")
			Expect(err).NotTo(HaveOccurred(), out)
			if strings.Contains(out, "role:slave") {
				Expect(out).To(ContainSubstring("master_link_status:up"), pod)
			}
		}
		b.Reset()
		for i := 1; i <= 200; i++ {
			fmt.Fprintf(&b, "GET rot:%d\n", i)
		}
		out, err = valkeyCLI(name+"-0", newPw, b.String())
		Expect(err).NotTo(HaveOccurred(), out)
		got := []string{}
		for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
			if !strings.HasPrefix(l, "-> Redirected") {
				got = append(got, l)
			}
		}
		Expect(got).To(HaveLen(200))
		for i, v := range got {
			Expect(v).To(Equal(strconv.Itoa(i+1)), "rot:%d", i+1)
		}
		cond, err := kubectl("get", "valkey", name, "-o",
			`jsonpath={.status.conditions[?(@.type=="Ready")].status} {.status.conditions[?(@.type=="Degraded")].status}`)
		Expect(err).NotTo(HaveOccurred())
		Expect(cond).To(Equal("True False"))
	})

	It("runs a ValkeyUser on every node, through rotations, restarts and deletion", Label("pr", "shard3"), func() {
		const name = "e2e-users"
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  replicas: 1
  volumePermissions: true
`, name))).To(Succeed())
		DeferCleanup(func() {
			_, _ = kubectl("delete", "valkeyuser", "orders", "--ignore-not-found", "--wait=true", "--timeout=2m")
			// Without the operator (the suite's cleanup may have removed it)
			// nothing takes the finalizer off.
			_, _ = kubectl("patch", "valkeyuser", "orders", "--type", "merge", "-p", `{"metadata":{"finalizers":null}}`)
			_, _ = kubectl("delete", "valkey", name, "--ignore-not-found", "--wait=true")
			_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+name, "--ignore-not-found")
		})
		waitForReady(name, 6)
		adminPw := crPassword(name)
		pods := make([]string, 6)
		for i := range pods {
			pods[i] = fmt.Sprintf("%s-%d", name, i)
		}

		By("starting every pod of a new Valkey from the ACL file")
		for _, pod := range pods {
			out, err := valkeyCLI(pod, adminPw, "", "config", "get", "aclfile")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("/valkey/auth/users.acl"), pod)
		}

		By("creating a ValkeyUser with a generated password")
		user := func(commands string) string {
			return fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: ValkeyUser
metadata:
  name: orders
  namespace: default
spec:
  valkeyRef:
    name: %s
  rotationGracePeriod: 20s
  keys: ["orders:*"]
  commands: [%s]
`, name, commands)
		}
		Expect(apply(user(`"+@connection", "+@read", "+@write", "-@dangerous"`))).To(Succeed())
		ready := func(g Gomega) {
			out, err := kubectl("get", "valkeyuser", "orders", "-o",
				`jsonpath={.status.conditions[?(@.type=="Ready")].status}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).To(Equal("True"))
		}
		Eventually(ready, 3*time.Minute, 2*time.Second).Should(Succeed())
		secretKey := func(key string) string {
			out, err := kubectl("get", "secret", "orders-valkey-user", "-o", "jsonpath={.data."+key+"}")
			Expect(err).NotTo(HaveOccurred())
			b, err := base64.StdEncoding.DecodeString(out)
			Expect(err).NotTo(HaveOccurred())
			return string(b)
		}
		pw := secretKey("password")
		Expect(pw).To(HaveLen(32))
		Expect(secretKey("uri")).To(Equal(fmt.Sprintf("redis://orders:%s@%s.default.svc:6379", pw, name)))

		By("logging in as the user on every primary and replica")
		for _, pod := range pods {
			out, err := valkeyCLIAs(pod, "orders", pw, "ping")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).To(ContainSubstring("PONG"), pod)
		}
		out, err := valkeyCLIAs(pods[0], "orders", pw, "set", "orders:1", "one")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(ContainSubstring("OK"))
		out, _ = valkeyCLIAs(pods[0], "orders", pw, "set", "billing:1", "one")
		Expect(out).To(ContainSubstring("NOPERM"))
		out, _ = valkeyCLIAs(pods[0], "orders", pw, "flushall")
		Expect(out).To(ContainSubstring("NOPERM"))

		By("keeping the user as it was when Valkey refuses its rules")
		Expect(apply(user(`"+@connection", "+@read", "+nosuchcommand"`))).To(Succeed())
		Eventually(func(g Gomega) {
			out, err := kubectl("get", "valkeyuser", "orders", "-o",
				`jsonpath={.status.conditions[?(@.type=="Accepted")].reason}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).To(Equal("InvalidRules"))
		}, 2*time.Minute, 2*time.Second).Should(Succeed())
		out, err = valkeyCLIAs(pods[0], "orders", pw, "set", "orders:2", "two")
		Expect(err).NotTo(HaveOccurred(), out)
		Expect(out).To(ContainSubstring("OK"), "the user lost its accepted rules")
		Expect(apply(user(`"+@connection", "+@read", "+@write", "-@dangerous"`))).To(Succeed())
		Eventually(ready, 2*time.Minute, 2*time.Second).Should(Succeed())

		By("rotating the password with a grace period")
		newPw := "orders-" + strconv.FormatInt(time.Now().UnixNano(), 36)
		_, err = kubectl("patch", "secret", "orders-valkey-user", "--type", "merge",
			"-p", fmt.Sprintf(`{"stringData":{"password":%q}}`, newPw))
		Expect(err).NotTo(HaveOccurred())
		for _, pod := range pods {
			Eventually(func(g Gomega) {
				out, err := valkeyCLIAs(pod, "orders", newPw, "ping")
				g.Expect(err).NotTo(HaveOccurred(), out)
				g.Expect(out).To(ContainSubstring("PONG"), pod)
			}, 3*time.Minute, 2*time.Second).Should(Succeed())
		}
		Eventually(func(g Gomega) {
			for _, pod := range pods {
				out, _ := valkeyCLIAs(pod, "orders", pw, "ping")
				g.Expect(out).NotTo(ContainSubstring("PONG"), "%s still takes the old password", pod)
			}
		}, 3*time.Minute, 5*time.Second).Should(Succeed())

		By("bringing a restarted pod back with the user")
		_, err = kubectl("delete", "pod", pods[1], "--wait=true")
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			out, err := valkeyCLIAs(pods[1], "orders", newPw, "ping")
			g.Expect(err).NotTo(HaveOccurred(), out)
			g.Expect(out).To(ContainSubstring("PONG"))
		}, 3*time.Minute, 2*time.Second).Should(Succeed())
		waitForReady(name, 6)

		By("removing the user from every node when the ValkeyUser is deleted")
		_, err = kubectl("delete", "valkeyuser", "orders", "--wait=true", "--timeout=2m")
		Expect(err).NotTo(HaveOccurred())
		for _, pod := range pods {
			out, err := valkeyCLI(pod, adminPw, "", "acl", "users")
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(out).NotTo(ContainSubstring("orders"), pod)
		}
		Eventually(func() error {
			_, err := kubectl("get", "secret", "orders-valkey-user")
			return err
		}, time.Minute, 2*time.Second).Should(HaveOccurred(), "the generated Secret outlived its ValkeyUser")
		cond, err := kubectl("get", "valkey", name, "-o",
			`jsonpath={.status.conditions[?(@.type=="Ready")].status} {.status.conditions[?(@.type=="Degraded")].status}`)
		Expect(err).NotTo(HaveOccurred())
		Expect(cond).To(Equal("True False"))
	})

	It("forms a cluster whose first image was bad", Label("pr", "shard3"), func() {
		const name = "e2e-typo"
		DeferCleanup(func() {
			_, _ = kubectl("delete", "valkey", name, "--ignore-not-found", "--wait=true")
			_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+name, "--ignore-not-found")
		})
		apply := exec.Command("kubectl", "apply", "-f", "-")
		apply.Stdin = strings.NewReader(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  image: %s
  volumePermissions: true
`, name, noSuchImage))
		_, err := utils.Run(apply)
		Expect(err).NotTo(HaveOccurred())
		waitForBadImage(name + "-0")
		repairImage(name)
		waitForReady(name, 3)
	})

	It("backs a cluster up to S3 and restores it into a new Valkey", Label("pr", "shard3"), func() {
		By("running an S3-compatible store (RustFS)")
		Expect(apply(fmt.Sprintf(`apiVersion: v1
kind: Secret
metadata:
  name: %[1]s
  namespace: default
stringData:
  AWS_ACCESS_KEY_ID: e2e-backup
  AWS_SECRET_ACCESS_KEY: e2e-backup-secret
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: %[1]s
  namespace: default
spec:
  selector:
    matchLabels: {app: %[1]s}
  template:
    metadata:
      labels: {app: %[1]s}
    spec:
      containers:
      - name: s3
        image: rustfs/rustfs:latest
        env:
        - {name: RUSTFS_ACCESS_KEY, value: e2e-backup}
        - {name: RUSTFS_SECRET_KEY, value: e2e-backup-secret}
        ports:
        - containerPort: 9000
        readinessProbe:
          tcpSocket: {port: 9000}
---
apiVersion: v1
kind: Service
metadata:
  name: %[1]s
  namespace: default
spec:
  selector: {app: %[1]s}
  ports:
  - {port: 9000, targetPort: 9000}
`, s3Name))).To(Succeed())
		_, err := kubectl("rollout", "status", "deployment/"+s3Name, "--timeout=5m")
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			_, _ = kubectl("delete", "pod", s3Name+"-mb", "--ignore-not-found", "--wait=true")
			out, err := kubectl("run", s3Name+"-mb", "--rm", "-i", "--restart=Never", "--image=curlimages/curl", "--",
				"-sf", "-X", "PUT", "--aws-sigv4", "aws:amz:us-east-1:s3", "--user", "e2e-backup:e2e-backup-secret",
				fmt.Sprintf("http://%s:9000/backups", s3Name))
			g.Expect(err).NotTo(HaveOccurred(), out)
		}, 3*time.Minute, 10*time.Second).Should(Succeed())

		By("writing keys to a cluster with replicas")
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 2
  replicas: 1
  volumePermissions: true
`, backupSource))).To(Succeed())
		waitForReady(backupSource, 4)
		srcPW := crPassword(backupSource)
		writeKeys(backupSource, srcPW)

		destination := fmt.Sprintf(`destination:
    s3:
      bucket: backups
      endpoint: %s:9000
      insecure: true
      prefix: e2e
      credentialsSecret: {name: %s}`, s3Name, s3Name)
		By("taking a backup")
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: ValkeyBackup
metadata:
  name: %s
  namespace: default
spec:
  valkeyName: %s
  %s
`, backupObject, backupSource, destination))).To(Succeed())
		Eventually(func(g Gomega) {
			phase, err := kubectl("get", "valkeybackup", backupObject, "-o", `jsonpath={.status.conditions[?(@.type=="Succeeded")].reason} {.status.conditions[?(@.type=="Succeeded")].message}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(phase).NotTo(HavePrefix("Failed"))
			g.Expect(phase).To(HavePrefix("Completed"))
		}, 5*time.Minute, 5*time.Second).Should(Succeed())
		out, err := kubectl("get", "valkeybackup", backupObject, "-o",
			`jsonpath={range .status.shards[*]}{.index}:{.slots}:{.pod}:{.bytes} {end}`)
		Expect(err).NotTo(HaveOccurred())
		shards := strings.Fields(out)
		Expect(shards).To(HaveLen(2), out)
		for _, sh := range shards {
			f := strings.Split(sh, ":")
			Expect(f[1]).NotTo(BeEmpty(), out)
			// Read from a synced replica, not the primary.
			Expect(nodeRole(backupSource, f[2])).To(Equal("replica"), out)
			n, err := strconv.Atoi(f[3])
			Expect(err).NotTo(HaveOccurred(), out)
			Expect(n).To(BeNumerically(">", 1000), out)
		}

		By("restoring it into a new Valkey")
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 2
  replicas: 1
  volumePermissions: true
  restore:
    backupName: %s
`, backupRestored, backupObject))).To(Succeed())
		waitForReady(backupRestored, 4)
		expectKeys(backupRestored, crPassword(backupRestored))
		Eventually(func(g Gomega) {
			restored, err := kubectl("get", "valkey", backupRestored, "-o",
				`jsonpath={.status.conditions[?(@.type=="Restored")].status}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(restored).To(Equal("True"))
			// Gone, so a pod that starts on an empty volume later syncs from
			// its shard instead of loading the backup again.
			out, _ := kubectl("get", "configmap,secret", backupRestored+"-restore", "--ignore-not-found", "-o", "name")
			g.Expect(strings.TrimSpace(out)).To(BeEmpty())
		}, 2*time.Minute, 5*time.Second).Should(Succeed())

		By("taking backups on a schedule and keeping the latest")
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: ValkeyScheduledBackup
metadata:
  name: %s
  namespace: default
spec:
  schedule: "@every 20s"
  keep: 1
  template:
    valkeyName: %s
    %s
`, backupSchedule, backupSource, strings.ReplaceAll(destination, "\n", "\n  ")))).To(Succeed())
		Eventually(func(g Gomega) {
			out, err := kubectl("get", "valkeybackup", "-l", "hyperspike.io/scheduled-backup="+backupSchedule,
				"-o", `jsonpath={range .items[*]}{.status.conditions[?(@.type=="Succeeded")].reason} {end}`)
			g.Expect(err).NotTo(HaveOccurred())
			last, err := kubectl("get", "valkeyscheduledbackup", backupSchedule, "-o", "jsonpath={.status.lastBackup}")
			g.Expect(err).NotTo(HaveOccurred())
			// At least two backups taken, and only the latest completed
			// one kept.
			g.Expect(last).NotTo(BeEmpty())
			g.Expect(strings.Count(out, "Completed")).To(Equal(1), out)
			events := eventReasons(backupSchedule)
			g.Expect(events).To(ContainSubstring("BackupDeleted"))
		}, 4*time.Minute, 5*time.Second).Should(Succeed())
		_, err = kubectl("delete", "valkeyscheduledbackup", backupSchedule, "--wait=true")
		Expect(err).NotTo(HaveOccurred())
	})

	// docs/design/per-node-workloads.md: one StatefulSet per node.
	It("runs, rolls, scales and hibernates a PerNode cluster", Label("pr", "shard2"), func() {
		const name = "e2e-pernode"
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  replicas: 1
  workloadModel: PerNode
  volumePermissions: true
  persistentVolumeClaimRetentionPolicy:
    whenScaled: Delete
    whenDeleted: Delete
`, name))).To(Succeed())
		DeferCleanup(func() {
			_, _ = kubectl("delete", "valkey", name, "--ignore-not-found", "--wait=true")
		})
		pod := func(i int) string { return fmt.Sprintf("%s-%d-0", name, i) }
		nodeSets := func(g Gomega) []string {
			out, err := kubectl("get", "sts", "-l", "app.kubernetes.io/instance="+name+",hyperspike.io/node", "-o", "name")
			g.Expect(err).NotTo(HaveOccurred())
			return utils.GetNonEmptyLines(out)
		}
		// waitNodes waits for the CR to be Ready on n nodes, each on its own
		// StatefulSet with its rollout done.
		waitNodes := func(n int) {
			time.Sleep(5 * time.Second)
			Eventually(func(g Gomega) {
				ready, err := kubectl("get", "valkey", name, "-o", "jsonpath={.status.ready}")
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(ready).To(Equal("true"))
				g.Expect(nodeSets(g)).To(HaveLen(n))
				for i := 0; i < n; i++ {
					out, err := kubectl("get", "sts", fmt.Sprintf("%s-%d", name, i), "-o",
						"jsonpath={.status.readyReplicas} {.status.currentRevision} {.status.updateRevision} {.spec.updateStrategy.rollingUpdate.partition}")
					g.Expect(err).NotTo(HaveOccurred())
					f := strings.Fields(out)
					g.Expect(f).To(HaveLen(4), out)
					g.Expect(f[0]).To(Equal("1"), "node %d: %s", i, out)
					g.Expect(f[1]).To(Equal(f[2]), "node %d is still rolling", i)
					g.Expect(f[3]).To(Equal("0"), "node %d is still held", i)
				}
				names, err := kubectl("get", "pods", "-l", "app.kubernetes.io/instance="+name+",app.kubernetes.io/component=valkey", "-o", "name")
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(utils.GetNonEmptyLines(names)).To(HaveLen(n))
			}, 10*time.Minute, 5*time.Second).Should(Succeed())
		}

		waitNodes(6)
		expectNodeStatus(name, 3, 3, false)
		for i := 0; i < 6; i++ {
			_, err := kubectl("get", "pvc", fmt.Sprintf("valkey-data-%s-%d", name, i))
			Expect(err).NotTo(HaveOccurred(), "node %d has no claim", i)
		}
		_, err := kubectl("get", "sts", name)
		Expect(err).To(HaveOccurred(), "a shared StatefulSet was made")
		pw := crPassword(name)
		writeKeysVia(pod(0), pw)
		expectClusterNodesVia := func(n int) {
			Eventually(func(g Gomega) {
				for i := 0; i < n; i++ {
					nodes, err := valkeyCLI(pod(i), pw, "", "cluster", "nodes")
					g.Expect(err).NotTo(HaveOccurred(), nodes)
					lines := utils.GetNonEmptyLines(nodes)
					g.Expect(lines).To(HaveLen(n), nodes)
					for _, l := range lines {
						g.Expect(l).NotTo(MatchRegexp(`\b(fail\??|noaddr|handshake)\b`), nodes)
					}
				}
			}, 3*time.Minute, 5*time.Second).Should(Succeed())
		}
		expectClusterNodesVia(6)

		By("rolling every node, one StatefulSet at a time")
		startWriter(name, pw)
		_, err = kubectl("patch", "valkey", name, "--type", "merge",
			"-p", `{"spec":{"extraConfig":"# e2e pernode rollout\n"}}`)
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			out, err := kubectl("get", "sts", "-l", "app.kubernetes.io/instance="+name+",hyperspike.io/node",
				"-o", "jsonpath={.items[*].spec.updateStrategy.rollingUpdate.partition}")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(out).To(ContainSubstring("1"), "the new template is not held")
		}, 2*time.Minute, time.Second).Should(Succeed())
		waitNodes(6)
		checkWrites(name, pw)
		expectKeysVia(pod(0), pw)
		expectClusterNodesVia(6)
		expectNodeStatus(name, 3, 3, false)

		By("scaling down, which removes the top nodes and their claims")
		_, err = kubectl("patch", "valkey", name, "--type", "merge", "-p", `{"spec":{"nodes":2}}`)
		Expect(err).NotTo(HaveOccurred())
		waitNodes(4)
		Eventually(func(g Gomega) {
			for i := 4; i < 6; i++ {
				_, err := kubectl("get", "pvc", fmt.Sprintf("valkey-data-%s-%d", name, i))
				g.Expect(err).To(HaveOccurred(), "claim %d is kept", i)
			}
		}, 3*time.Minute, 5*time.Second).Should(Succeed())
		expectKeysVia(pod(0), pw)
		expectClusterNodesVia(4)

		By("hibernating, which stops every node and keeps the claims")
		_, err = kubectl("annotate", "valkey", name, "hyperspike.io/hibernation=on", "--overwrite")
		Expect(err).NotTo(HaveOccurred())
		Eventually(func(g Gomega) {
			names, err := kubectl("get", "pods", "-l", "app.kubernetes.io/instance="+name+",app.kubernetes.io/component=valkey", "-o", "name")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(utils.GetNonEmptyLines(names)).To(BeEmpty())
			cond, err := kubectl("get", "valkey", name, "-o", `jsonpath={.status.conditions[?(@.type=="Hibernated")].status}`)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(cond).To(Equal("True"))
		}, 5*time.Minute, 5*time.Second).Should(Succeed())
		_, err = kubectl("annotate", "valkey", name, "hyperspike.io/hibernation-")
		Expect(err).NotTo(HaveOccurred())
		waitNodes(4)
		expectKeysVia(pod(0), pw)
		expectClusterNodesVia(4)
		Expect(eventReasons(name)).NotTo(ContainSubstring("FailoverTimeout"))
	})

	It("spreads the primaries over the Kubernetes nodes, unless told not to", Label("pr", "shard2"), func() {
		workers, err := kubectl("get", "nodes", "-o",
			`jsonpath={range .items[*]}{.metadata.name}{" "}{.spec.taints[*].effect}{"\n"}{end}`)
		Expect(err).NotTo(HaveOccurred())
		schedulable := 0
		for _, l := range utils.GetNonEmptyLines(workers) {
			if !strings.Contains(l, "NoSchedule") {
				schedulable++
			}
		}
		if schedulable < 2 {
			Skip("needs two schedulable Kubernetes nodes")
		}
		const name = "e2e-spread"
		DeferCleanup(func() {
			_, _ = kubectl("delete", "valkey", name, "--ignore-not-found", "--wait=true")
			_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+name, "--ignore-not-found")
		})
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 2
  replicas: 1
  volumePermissions: true
`, name))).To(Succeed())
		waitForReady(name, 4)
		pw := crPassword(name)
		pod := func(i int) string { return fmt.Sprintf("%s-%d", name, i) }
		host := func(p string) string {
			out, err := kubectl("get", "pod", p, "-o", "jsonpath={.spec.nodeName}")
			Expect(err).NotTo(HaveOccurred())
			return out
		}
		// primaryHosts is how many primaries each Kubernetes node runs.
		primaryHosts := func(g Gomega) map[string]int {
			out := map[string]int{}
			for i := range 4 {
				role, err := valkeyCLI(pod(i), pw, "", "role")
				g.Expect(err).NotTo(HaveOccurred(), role)
				if strings.HasPrefix(role, "master") {
					out[host(pod(i))]++
				}
			}
			return out
		}
		poke := func() {
			_, err := kubectl("annotate", "valkey", name, "--overwrite",
				fmt.Sprintf("e2e.hyperspike.io/poke=%d", time.Now().UnixNano()))
			Expect(err).NotTo(HaveOccurred())
		}
		// on is a Kubernetes node that runs a pod of either shard. With two
		// nodes each is one, as the replicas are kept off their primary's;
		// with more, the four pods may be spread too thin for any.
		on := ""
		shards := map[string]map[string]bool{}
		for i := range 4 {
			id, err := valkeyCLI(pod(i), pw, "", "cluster", "myshardid")
			Expect(err).NotTo(HaveOccurred(), id)
			h := host(pod(i))
			if shards[h] == nil {
				shards[h] = map[string]bool{}
			}
			shards[h][strings.TrimSpace(id)] = true
		}
		for h, s := range shards {
			if len(s) == 2 {
				on = h
			}
		}
		if on == "" {
			Skip("no Kubernetes node runs a pod of either shard")
		}
		// crowd fails over the replicas on that node, which puts both
		// primaries there, as failovers can leave them. CLUSTER FAILOVER
		// answers before the promotion, so it waits for each to land: the
		// primaries are then known to have shared the node, and what spreads
		// them afterwards is the operator (a Failover event may already be
		// there from when the cluster formed).
		crowd := func() {
			for i := range 4 {
				role, err := valkeyCLI(pod(i), pw, "", "role")
				Expect(err).NotTo(HaveOccurred(), role)
				if strings.HasPrefix(role, "slave") && host(pod(i)) == on {
					out, err := valkeyCLI(pod(i), pw, "", "cluster", "failover")
					Expect(err).NotTo(HaveOccurred(), out)
					Eventually(func(g Gomega) {
						role, err := valkeyCLI(pod(i), pw, "", "role")
						g.Expect(err).NotTo(HaveOccurred(), role)
						g.Expect(role).To(HavePrefix("master"))
					}, 30*time.Second, 200*time.Millisecond).Should(Succeed())
				}
			}
		}

		By("putting both primaries on one Kubernetes node, which the operator spreads again")
		startWriter(name, pw)
		crowd()
		poke()
		Eventually(func(g Gomega) {
			g.Expect(primaryHosts(g)).To(HaveLen(2))
			events, err := kubectl("get", "events", "--field-selector", "reason=Failover,involvedObject.name="+name,
				"-o", "jsonpath={.items[*].message}")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(events).To(ContainSubstring("shares its node or zone with another primary"))
		}, 3*time.Minute, 2*time.Second).Should(Succeed())
		waitForReady(name, 4)
		By("keeping them spread, with no move back")
		Consistently(func(g Gomega) {
			g.Expect(primaryHosts(g)).To(HaveLen(2))
		}, 20*time.Second, 5*time.Second).Should(Succeed())
		checkWrites(name, pw)

		By("leaving them be with primaryPlacement Any")
		_, err = kubectl("patch", "valkey", name, "--type", "merge", "-p", `{"spec":{"primaryPlacement":"Any"}}`)
		Expect(err).NotTo(HaveOccurred())
		// Crowd them only once the operator has read Any: a reconcile still
		// on the old spec would spread them again.
		Eventually(func(g Gomega) {
			out, err := kubectl("get", "valkey", name, "-o",
				"jsonpath={.metadata.generation} {.status.observedGeneration}")
			g.Expect(err).NotTo(HaveOccurred())
			f := strings.Fields(out)
			g.Expect(f).To(HaveLen(2))
			g.Expect(f[1]).To(Equal(f[0]))
		}, time.Minute, time.Second).Should(Succeed())
		crowd()
		Eventually(func(g Gomega) {
			g.Expect(primaryHosts(g)).To(HaveLen(1))
		}, time.Minute, 2*time.Second).Should(Succeed())
		poke()
		Consistently(func(g Gomega) {
			g.Expect(primaryHosts(g)).To(HaveLen(1))
		}, 30*time.Second, 5*time.Second).Should(Succeed())
	})

	It("never panics", Label("pr", "shard1", "shard2", "shard3"), func() {
		expectNoOperatorPanics()
	})
})
