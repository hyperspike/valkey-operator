package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"hyperspike.io/valkey-operator/test/utils"
)

const (
	chaosName      = "e2e-chaos"
	chaosPods      = 6
	chaosNamespace = "chaos-mesh"
	chaosChart     = "https://charts.chaos-mesh.org/chaos-mesh-2.8.9.tgz"
	partitionName  = "e2e-partition"
	killName       = "e2e-kill"

	// Valkey saves and replicates asynchronously: a primary that dies may take
	// the writes it acknowledged last with it. That is a moment's worth of
	// them, at the writer's 10 per second.
	maxLostToAKill = 10
	// A primary that is cut off goes on acknowledging writes until it has not
	// heard from the majority for the cluster-node-timeout (15s), and drops
	// them when it comes back as a replica.
	maxLostToAPartition = 200
)

// isolate cuts pod off from the other pods of the cluster, both ways, with
// Chaos Mesh. The operator, the kubelet and clients still reach it.
func isolate(pod string, pods int) {
	var others []string
	for i := 0; i < pods; i++ {
		if p := fmt.Sprintf("%s-%d", chaosName, i); p != pod {
			others = append(others, p)
		}
	}
	Expect(apply(fmt.Sprintf(`apiVersion: chaos-mesh.org/v1alpha1
kind: NetworkChaos
metadata:
  name: %s
  namespace: default
spec:
  action: partition
  direction: both
  mode: all
  selector:
    pods:
      default: [%s]
  target:
    mode: all
    selector:
      pods:
        default: [%s]
`, partitionName, pod, strings.Join(others, ", ")))).To(Succeed())
	_, err := kubectl("wait", "networkchaos/"+partitionName, "--for=condition=AllInjected", "--timeout=2m")
	Expect(err).NotTo(HaveOccurred())
}

// heal ends what isolate began.
func heal() {
	By("healing the partition")
	_, err := kubectl("delete", "networkchaos", partitionName, "--wait=true", "--timeout=2m")
	Expect(err).NotTo(HaveOccurred())
}

// crash kills pod's server with SIGKILL, through the container runtime.
// Deleting the pod wouldn't do, not even by force: the kubelet still runs the
// preStop hook, which hands the shard over first.
func crash(pod string) {
	// A PodChaos injects once: drop the last test's, so that this one kills.
	_, err := kubectl("delete", "podchaos", killName, "--ignore-not-found", "--wait")
	Expect(err).NotTo(HaveOccurred())
	DeferCleanup(func() {
		_, _ = kubectl("delete", "podchaos", killName, "--ignore-not-found")
	})
	Expect(apply(fmt.Sprintf(`apiVersion: chaos-mesh.org/v1alpha1
kind: PodChaos
metadata:
  name: %s
  namespace: default
spec:
  action: container-kill
  mode: all
  containerNames: [valkey]
  selector:
    pods:
      default: [%s]
`, killName, pod))).To(Succeed())
	_, err = kubectl("wait", "podchaos/"+killName, "--for=condition=AllInjected", "--timeout=2m")
	Expect(err).NotTo(HaveOccurred())
}

// expectTakenOver waits until a pod other than the named one is the primary
// of the slots it owned, as the pod asked sees it.
func expectTakenOver(pw, asked, oldID string, shard int) {
	Eventually(func(g Gomega) {
		out, err := valkeyCLI(asked, pw, "", "cluster", "nodes")
		g.Expect(err).NotTo(HaveOccurred(), out)
		owner := slotOwners(out)[shard]
		g.Expect(owner).NotTo(BeEmpty(), out)
		g.Expect(owner).NotTo(Equal(oldID), out)
	}, 3*time.Minute, time.Second).Should(Succeed())
}

// expectOneView checks that every node names the same owner of each shard: no
// two nodes think they are its primary.
func expectOneView(pw string) {
	expectClusterNodes(chaosName, pw, chaosPods)
	By("checking every node names the same primaries")
	Eventually(func(g Gomega) {
		var want map[int]string
		for i := 0; i < chaosPods; i++ {
			out, err := valkeyCLI(fmt.Sprintf("%s-%d", chaosName, i), pw, "", "cluster", "nodes")
			g.Expect(err).NotTo(HaveOccurred(), out)
			owners := slotOwners(out)
			if want == nil {
				want = owners
			}
			g.Expect(owners).To(HaveLen(3), out)
			g.Expect(owners).To(Equal(want), out)
		}
	}, 2*time.Minute, 2*time.Second).Should(Succeed())
}

// The audit's item 3.7: failures that no preStop hook or operator gets to
// prepare for. What was written before one has to survive it.
var _ = Describe("a cluster with replicas under failure", Ordered, Label("chaos"), func() {
	var pw string
	var installedChaosMesh bool

	// victim is a primary, its node ID and its shard's first slot, and
	// another pod of the cluster.
	victim := func() (pod, id, other string, shard int) {
		pod = primaryPod(chaosName, pw, chaosPods)
		out, err := valkeyCLI(pod, pw, "", "cluster", "myid")
		Expect(err).NotTo(HaveOccurred(), out)
		id = strings.TrimSpace(out)
		nodes, err := valkeyCLI(pod, pw, "", "cluster", "nodes")
		Expect(err).NotTo(HaveOccurred(), nodes)
		shard = -1
		for s, owner := range slotOwners(nodes) {
			if owner == id {
				shard = s
			}
		}
		Expect(shard).To(BeNumerically(">=", 0), nodes)
		other = chaosName + "-0"
		if other == pod {
			other = chaosName + "-1"
		}
		return pod, id, other, shard
	}

	BeforeAll(func() {
		buildImages()
		deployOperator()
		if _, err := kubectl("get", "crd", "networkchaos.chaos-mesh.org"); err != nil {
			By("installing Chaos Mesh")
			_, err := utils.Run(exec.Command("make", "helm"))
			Expect(err).NotTo(HaveOccurred())
			installedChaosMesh = true
			helm("install", "chaos-mesh", chaosChart, "-n", chaosNamespace, "--create-namespace", "--wait", "--timeout", "10m",
				"--set", "chaosDaemon.runtime=containerd",
				"--set", "chaosDaemon.socketPath=/run/containerd/containerd.sock",
				"--set", "controllerManager.replicaCount=1", "--set", "dashboard.create=false", "--set", "dnsServer.create=false")
		}
		Expect(apply(fmt.Sprintf(`apiVersion: hyperspike.io/v1
kind: Valkey
metadata:
  name: %s
  namespace: default
spec:
  nodes: 3
  replicas: 1
  volumePermissions: true
  # The default persistence, snapshots: a primary that crashes comes back on
  # its last snapshot, and only start.sh holding it back keeps its replica
  # from syncing that and dropping the writes since.
`, chaosName))).To(Succeed())
		waitForReady(chaosName, chaosPods)
		expectNodeStatus(chaosName, 3, 3, false)
		pw = crPassword(chaosName)
	})

	// Each failure starts from a whole dataset that every replica has.
	BeforeEach(func() {
		writeKeys(chaosName, pw)
		expectNodeStatus(chaosName, 3, 3, false)
	})

	AfterAll(func() {
		if os.Getenv("E2E_KEEP") != "" {
			return
		}
		By("cleaning up")
		if installedChaosMesh {
			_, _ = kubectl("delete", "podchaos,networkchaos", "--all", "--wait=true", "--timeout=2m")
			helm("uninstall", "chaos-mesh", "-n", chaosNamespace, "--ignore-not-found", "--wait")
			_, _ = kubectl("delete", "ns", chaosNamespace, "--ignore-not-found")
			crds, _ := kubectl("get", "crd", "-o", "name")
			for _, crd := range utils.GetNonEmptyLines(crds) {
				if strings.HasSuffix(crd, ".chaos-mesh.org") {
					_, _ = kubectl("delete", crd, "--wait=false")
				}
			}
		}
		_, _ = kubectl("delete", "pod", writerPod, "--ignore-not-found", "--wait=false")
		_, _ = kubectl("delete", "valkey", chaosName, "--ignore-not-found", "--wait=true")
		_, _ = kubectl("delete", "pvc", "-l", "app.kubernetes.io/instance="+chaosName, "--ignore-not-found")
		_, _ = kubectl("delete", "ns", namespace, "--ignore-not-found")
	})

	It("survives a primary that crashes", func() {
		pod, _, _, _ := victim()
		restarts := func() (string, error) {
			return kubectl("get", "pod", pod, "-o", `jsonpath={.metadata.uid} {.status.containerStatuses[?(@.name=="valkey")].restartCount}`)
		}
		before, err := restarts()
		Expect(err).NotTo(HaveOccurred())
		startWriter(chaosName, pw)
		By("killing the server of " + pod)
		crash(pod)
		Eventually(restarts, time.Minute, time.Second).ShouldNot(Equal(before))
		// It is back on its volume as the replica of the one that took over,
		// and syncs the writes since its last snapshot from it.
		Eventually(func() (string, error) { return valkeyCLI(pod, pw, "", "role") }, 2*time.Minute, time.Second).
			Should(HavePrefix("slave"), "the crashed primary was not held back until its replica took over")
		waitForReady(chaosName, chaosPods)
		expectNodeStatus(chaosName, 3, 3, false)
		expectOneView(pw)
		_, _, lost := stopWriter(chaosName, pw)
		Expect(len(lost)).To(BeNumerically("<=", maxLostToAKill))
		expectKeys(chaosName, pw)
		expectNoOperatorPanics()
	})

	It("restarts a primary that crashes with an append-only file at once", func() {
		By("switching to the append-only file")
		_, err := kubectl("patch", "valkey", chaosName, "--type=merge", "-p", `{"spec":{"persistence":{"mode":"aof"}}}`)
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() (string, error) {
			return kubectl("get", "valkey", chaosName, "-o", "jsonpath={.status.persistence.mode}/{.status.persistenceSwitch}")
		}, 5*time.Minute, 2*time.Second).Should(Equal("aof/"))
		DeferCleanup(func() {
			By("switching back to snapshots")
			_, err := kubectl("patch", "valkey", chaosName, "--type=merge", "-p", `{"spec":{"persistence":{"mode":"rdb"}}}`)
			Expect(err).NotTo(HaveOccurred())
			Eventually(func() (string, error) {
				return kubectl("get", "valkey", chaosName, "-o", "jsonpath={.status.persistence.mode}/{.status.persistenceSwitch}")
			}, 5*time.Minute, 2*time.Second).Should(Equal("rdb/"))
		})
		writeKeys(chaosName, pw)

		pod, _, _, _ := victim()
		restarts := func() (string, error) {
			return kubectl("get", "pod", pod, "-o", `jsonpath={.metadata.uid} {.status.containerStatuses[?(@.name=="valkey")].restartCount}`)
		}
		before, err := restarts()
		Expect(err).NotTo(HaveOccurred())
		startWriter(chaosName, pw)
		By("killing the server of " + pod)
		crash(pod)
		Eventually(restarts, time.Minute, time.Second).ShouldNot(Equal(before))
		// Its writes are in the append-only file: start.sh has nothing to
		// wait for, and the server starts straight away.
		Eventually(func() (string, error) {
			out, err := valkeyCLI(pod, pw, "", "ping")
			return strings.TrimSpace(out), err
		}, time.Minute, time.Second).Should(Equal("PONG"))
		logs, err := kubectl("logs", pod, "-c", "valkey")
		Expect(err).NotTo(HaveOccurred())
		Expect(logs).NotTo(ContainSubstring("waiting up to"), "start.sh held back a primary with an append-only file")
		waitForReady(chaosName, chaosPods)
		expectNodeStatus(chaosName, 3, 3, false)
		expectOneView(pw)
		_, _, lost := stopWriter(chaosName, pw)
		Expect(len(lost)).To(BeNumerically("<=", maxLostToAKill))
		expectKeys(chaosName, pw)
		expectNoOperatorPanics()
	})

	It("survives a primary that is lost with its volume", func() {
		pod, id, other, shard := victim()
		pvc, err := kubectl("get", "pod", pod, "-o", "jsonpath={.spec.volumes[*].persistentVolumeClaim.claimName}")
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.Fields(pvc)).To(HaveLen(1), pvc)
		uid, err := kubectl("get", "pvc", pvc, "-o", "jsonpath={.metadata.uid}")
		Expect(err).NotTo(HaveOccurred())
		By("cutting off " + pod + ", so that it can't hand its shard over")
		isolate(pod, chaosPods)
		By("deleting it and its volume")
		_, err = kubectl("delete", "pvc", pvc, "--wait=false")
		Expect(err).NotTo(HaveOccurred())
		_, err = kubectl("delete", "pod", pod, "--grace-period=0", "--force")
		Expect(err).NotTo(HaveOccurred())

		// The node is gone for good: its replica has the data, and takes over.
		expectTakenOver(pw, other, id, shard)
		heal()
		waitForReady(chaosName, chaosPods)
		now, err := kubectl("get", "pvc", pvc, "-o", "jsonpath={.metadata.uid}")
		Expect(err).NotTo(HaveOccurred())
		Expect(now).NotTo(Equal(uid), "the volume was not replaced")
		expectNodeStatus(chaosName, 3, 3, false)
		expectOneView(pw)
		expectKeys(chaosName, pw)
		expectNoOperatorPanics()
	})

	It("survives a primary that is cut off from the others", func() {
		pod, id, other, shard := victim()
		pods := podGenerations(chaosName)
		startWriter(chaosName, pw)
		By("cutting off " + pod)
		isolate(pod, chaosPods)
		expectTakenOver(pw, other, id, shard)

		heal()
		waitForReady(chaosName, chaosPods)
		expectNodeStatus(chaosName, 3, 3, false)
		expectOneView(pw)
		Eventually(func() (string, error) { return valkeyCLI(pod, pw, "", "role") }, time.Minute, time.Second).
			Should(HavePrefix("slave"), "the old primary follows the one that took over")
		Expect(podGenerations(chaosName)).To(Equal(pods), "a partition is no reason to restart a pod")
		_, _, lost := stopWriter(chaosName, pw)
		Expect(len(lost)).To(BeNumerically("<=", maxLostToAPartition))
		expectKeys(chaosName, pw)
		expectNoOperatorPanics()
	})
})
