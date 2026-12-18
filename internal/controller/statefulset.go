/*
Copyright 2024 Dan Molik.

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

package controller

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/google/go-cmp/cmp"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/log"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
	"hyperspike.io/valkey-operator/internal/resources"
)

func (r *ValkeyReconciler) upsertStatefulSet(ctx context.Context, valkey *hyperv1.Valkey) error {
	return r.reconcileStatefulSet(ctx, valkey, false)
}

// reconcileStatefulSet applies the StatefulSet. With holdReplicas, every
// change except a shrink of the replica count is applied: used while the
// slots of the pods to be removed have not been drained yet.
//
// The API server says whether an apply would change the pod template, which
// restarts the pods: it is asked with a dry run. A change is then applied
// together with the partition that holds it (holdAll), never before it, or
// the StatefulSet controller would replace every pod at its own pace.
func (r *ValkeyReconciler) reconcileStatefulSet(ctx context.Context, valkey *hyperv1.Valkey, holdReplicas bool) error {
	sts, err := r.desiredStatefulSet(ctx, valkey)
	if err != nil {
		return err
	}
	existing := &appsv1.StatefulSet{}
	if err := r.Get(ctx, client.ObjectKeyFromObject(sts), existing); apierrors.IsNotFound(err) {
		if resources.HasModuleImage(valkey) {
			// Ask first whether the server keeps the module image volumes:
			// once the StatefulSet is there, its pods are on their way.
			stored := sts.DeepCopy()
			if err := r.Create(ctx, stored, client.DryRunAll); err != nil {
				return fmt.Errorf("checking StatefulSet %s: %w", client.ObjectKeyFromObject(sts), err)
			}
			if err := r.checkModuleVolumes(valkey, &stored.Spec.Template.Spec); err != nil {
				return err
			}
		}
		sessionFrom(ctx).changed()
		sts.Annotations = r.appliedAnnotations(valkey)
		setUserConfigShape(sts, resources.UserConfigShape(valkey))
		if _, err := r.applyChild(ctx, valkey, sts); err != nil {
			return err
		}
		r.setModuleImageCondition(valkey, true)
		if t := trackerFrom(ctx); t != nil {
			t.rolloutPods = ptr.To(int32(0))
		}
		recordWorkload(valkey, sts)
		// Created on this operator's template: nothing of its waits, also
		// if the StatefulSet it replaces did.
		r.setUpgradePending(valkey, "")
		return nil
	} else if err != nil {
		return err
	}
	if err := foreignStatefulSet(existing, valkey); err != nil {
		return err
	}
	if err := r.checkStorageSpec(ctx, valkey, existing); err != nil {
		return err
	}
	keepImmutable(existing, sts)
	keepLiveConfigHash(valkey, existing, sts)
	if holdReplicas {
		// Keep the pods until their slots have moved; apply everything else.
		sts.Spec.Replicas = ptr.To(heldReplicas(existing, *sts.Spec.Replicas))
	}
	sts.Spec.UpdateStrategy = liveStrategy(valkey, existing)

	// What is already there, as far as restarting pods goes: anything left
	// that the dry run changes in the template is a reason to.
	quiet := sts.DeepCopy()
	stored, err := r.dryRunQuiet(ctx, valkey, existing, quiet)
	if err != nil {
		return err
	}
	if err := r.checkModuleVolumes(valkey, &stored.Spec.Template.Spec); err != nil {
		return err
	}
	wait, applied := "", false
	if equality.Semantic.DeepEqual(stored.Spec.Template, existing.Spec.Template) {
		sts = quiet
		if sts.Annotations, err = r.settledAnnotations(ctx, valkey, liveStatefulSet(existing)); err != nil {
			return err
		}
	} else {
		if sts.Annotations, wait, err = r.admitTemplate(ctx, valkey, liveStatefulSet(existing), &quiet.Spec.Template); err != nil {
			return err
		}
		if sts.Annotations[upgradingAnnotation] != "" && existing.Annotations[upgradingAnnotation] == "" {
			// It took a place: give it back unless it is applied.
			defer func() {
				if !applied {
					r.places.release(client.ObjectKeyFromObject(valkey))
				}
			}()
		}
		switch {
		case wait != "":
			sts.Spec.Template = *existing.Spec.Template.DeepCopy()
			stored.Spec.Template = existing.Spec.Template
		case gatedRollout(valkey):
			sts.Spec.UpdateStrategy = holdAll(existing)
		}
	}
	if wait != "" {
		// The template stays as it is, and with it what it was made from.
		setUserConfigShape(sts, waitingConfigShape(valkey, existing))
	} else {
		setUserConfigShape(sts, resources.UserConfigShape(valkey))
	}
	r.setRetentionPolicyCondition(valkey, equality.Semantic.DeepEqual(
		resources.NormalizeRetentionPolicy(stored.Spec.PersistentVolumeClaimRetentionPolicy),
		resources.NormalizeRetentionPolicy(sts.Spec.PersistentVolumeClaimRetentionPolicy)))

	changed, err := changedFields(&existing.Spec, &stored.Spec)
	if err != nil {
		return err
	}
	if len(changed) > 0 {
		// The pods are about to change under what they reported.
		sessionFrom(ctx).changed()
	}
	if _, err := r.applyChild(ctx, valkey, sts); err != nil {
		return err
	}
	applied = true
	if err := r.clearHibernatedReplicas(ctx, existing, ptr.Deref(sts.Spec.Replicas, 1)); err != nil {
		return err
	}
	r.setModuleImageCondition(valkey, true)
	// Only now is it what the pods are made from.
	r.setUpgradePending(valkey, wait)
	recordWorkload(valkey, sts)
	if t := trackerFrom(ctx); t != nil {
		t.upgrading = sts.Annotations[upgradingAnnotation] != ""
		// The rollout gauge, from what was just read and applied: the
		// steps after this one move only the partition.
		roll := existing.DeepCopy()
		roll.Spec.Replicas = sts.Spec.Replicas
		if !equality.Semantic.DeepEqual(stored.Spec.Template, existing.Spec.Template) {
			// A new template: every pod is to be replaced, though the status
			// read before it still says none is.
			t.rolloutPods = ptr.To(podsToReplace(roll))
		} else {
			t.rolloutPods = ptr.To(podsToRoll(roll))
		}
	}
	if len(changed) == 0 {
		return nil
	}
	r.Recorder.Eventf(valkey, nil, corev1.EventTypeNormal, "Updated", "Update", "%s",
		fmt.Sprintf("StatefulSet %s/%s is updated (%s)", valkey.Namespace, valkey.Name, strings.Join(changed, ", ")))
	return nil
}

// desiredStatefulSet builds the StatefulSet from the spec and the state the
// pod template depends on.
func (r *ValkeyReconciler) desiredStatefulSet(ctx context.Context, valkey *hyperv1.Valkey) (*appsv1.StatefulSet, error) {
	global, err := r.loadGlobal(ctx, valkey)
	if err != nil {
		return nil, err
	}
	opts := resources.StatefulSetOptions{Config: r.GlobalConfig, Global: global.view(valkey)}
	if !valkey.Spec.AnonymousAuth {
		st, err := r.readAuthConf(ctx, valkey)
		if err != nil {
			return nil, err
		}
		opts.PasswordRevision = st.revision
		opts.ACLFile = st.aclRevision != ""
	}
	sts := resources.StatefulSet(valkey, opts)
	return sts, controllerutil.SetControllerReference(valkey, sts, r.Scheme)
}

// keepImmutable carries over what of the live StatefulSet can't or shouldn't
// change.
func keepImmutable(existing, sts *appsv1.StatefulSet) {
	// VALKEY_NODES only tells the probes whether this is a single node. Keep
	// the existing value while the cluster stays multi-node: rewriting it on
	// every scale changed the pod template and restarted every pod.
	preserveNodesEnv(existing.Spec.Template.Spec.Containers[0].Env, sts.Spec.Template.Spec.Containers[0].Env)

	// The selector and volume claim templates are immutable. Older operator
	// versions put the CR's labels in both, so carry over whatever the live
	// object has and keep the pod template matching its selector; otherwise a
	// label change on the CR made every StatefulSet update invalid.
	sts.Spec.Selector = existing.Spec.Selector
	sts.Spec.VolumeClaimTemplates = existing.Spec.VolumeClaimTemplates
	if existing.Spec.Selector != nil {
		sts.Spec.Template.Labels = resources.MergeLabels(sts.Spec.Template.Labels, existing.Spec.Selector.MatchLabels)
	}
}

// keepLiveConfigHash keeps the pod template's config hash when modules and
// extraConfig differ from what the pods were made from only in live
// directives that were added or have a new value, which the liveConfig phase
// applies without a restart. When one was removed, it makes sure the hash
// changes, and from then on never goes back to an earlier one: a pod that a
// rollout hasn't restarted yet may still run what was removed, and on the
// hash it was made with it would count as up to date.
func keepLiveConfigHash(valkey *hyperv1.Valkey, existing, sts *appsv1.StatefulSet) {
	shape := recordedConfigShape(existing)
	if shape == "" {
		return
	}
	was, hashed := existing.Spec.Template.Annotations[resources.UserConfigHashAnnotation]
	same, removed := resources.CompareUserConfigShape(shape, valkey)
	hash := was
	switch {
	case removed, !same && resources.IsRestartConfigHash(was):
		hash = resources.RestartConfigHash(was, sts.Spec.Template.Annotations[resources.UserConfigHashAnnotation])
	case !same:
		return
	case !hashed:
		// Made without any extraConfig, and all it has now is live.
		delete(sts.Spec.Template.Annotations, resources.UserConfigHashAnnotation)
		return
	}
	if sts.Spec.Template.Annotations == nil {
		sts.Spec.Template.Annotations = map[string]string{}
	}
	sts.Spec.Template.Annotations[resources.UserConfigHashAnnotation] = hash
}

// recordedConfigShape is the shape of what a StatefulSet's pods were made
// from and given since, or "" if it is from before shapes and there is no
// telling.
func recordedConfigShape(existing *appsv1.StatefulSet) string {
	if shape := existing.Annotations[resources.UserConfigShapeAnnotation]; shape != "" {
		return shape
	}
	if _, hashed := existing.Spec.Template.Annotations[resources.UserConfigHashAnnotation]; hashed {
		return ""
	}
	return resources.NoUserConfigShape
}

// waitingConfigShape is the shape to record while a new pod template waits:
// that of the live template, with the live directives the spec has now. The
// liveConfig phase doesn't wait, so the nodes are given those, and removing
// one has to restart them.
func waitingConfigShape(valkey *hyperv1.Valkey, existing *appsv1.StatefulSet) string {
	shape := recordedConfigShape(existing)
	if shape == "" {
		return ""
	}
	return resources.AddLiveDirectives(shape, valkey)
}

// setUserConfigShape records what the pods are made from and given since. A
// StatefulSet with no config hash and no shape has no user config.
func setUserConfigShape(sts *appsv1.StatefulSet, shape string) {
	_, hashed := sts.Spec.Template.Annotations[resources.UserConfigHashAnnotation]
	if shape == "" || shape == resources.NoUserConfigShape && !hashed {
		return
	}
	if sts.Annotations == nil {
		sts.Annotations = map[string]string{}
	}
	sts.Annotations[resources.UserConfigShapeAnnotation] = shape
}

// heldReplicas is the replica count of a shrink that waits for its slots to
// move: the pods there are, or, woken from hibernation, as many as it had.
func heldReplicas(existing *appsv1.StatefulSet, desired int32) int32 {
	return max(desired, ptr.Deref(existing.Spec.Replicas, 1), hibernatedReplicas(existing))
}

// clearHibernatedReplicas takes the size hibernation recorded off a
// StatefulSet woken to replicas: its replica count says it now. hibernate
// wrote it with a patch, so an apply doesn't remove it.
func (r *ValkeyReconciler) clearHibernatedReplicas(ctx context.Context, sts *appsv1.StatefulSet, replicas int32) error {
	if _, ok := sts.Annotations[hibernatedReplicasAnnotation]; !ok || replicas == 0 {
		return nil
	}
	patch := client.MergeFrom(sts.DeepCopy())
	delete(sts.Annotations, hibernatedReplicasAnnotation)
	if err := r.Patch(ctx, sts, patch); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("clearing the hibernated size: %w", err)
	}
	return nil
}

// rollingAnnotations are the pod template annotations whose change is a
// reason to restart the pods: they stand for a change in what the pods read
// at startup.
var rollingAnnotations = []string{resources.UserConfigHashAnnotation, resources.PasswordRevisionAnnotation,
	resources.PodMetadataHashAnnotation, resources.ACLFileAnnotation}

// quietTemplate is the desired pod template without the changes that are no
// reason to restart the pods, which wait for the next rollout that has one:
//
//   - the labels and annotations copied from the Valkey, apart from
//     rollingAnnotations;
//   - the move to auth.conf of a template from before it (legacyAuthTemplate);
//   - the exporter's move to the _exporter user (legacyExporterTemplate);
//   - the move to start.sh (legacyStartTemplate);
//   - announcing the pod IP (legacyAnnounceTemplate);
//   - starting with the ACL file, unless the Valkey has ValkeyUsers (aclUsers),
//     which only the file defines: a pod from before it has the default and
//     internal users from auth.conf;
//   - an empty affinity (which turns the default one off) where there is none:
//     the API server stores one or the other depending on what was there
//     before.
func quietTemplate(valkey *hyperv1.Valkey, live, desired *corev1.PodTemplateSpec, aclUsers bool) *corev1.PodTemplateSpec {
	t := desired.DeepCopy()
	if usesStartScript(t) && !usesStartScript(live) {
		t = legacyStartTemplate(t)
	}
	if announcesIP(t) && !announcesIP(live) {
		t = legacyAnnounceTemplate(t)
	}
	if usesExporterUser(t) && !usesExporterUser(live) {
		t = legacyExporterTemplate(valkey, t)
	}
	if usesAuthConf(t) && !usesAuthConf(live) {
		t = legacyAuthTemplate(valkey, t)
	}
	if none := (corev1.Affinity{}); t.Spec.Affinity != nil && *t.Spec.Affinity == none &&
		ptr.Deref(live.Spec.Affinity, none) == none {
		t.Spec.Affinity = live.Spec.Affinity
	}
	t.Labels = maps.Clone(live.Labels)
	t.Annotations = maps.Clone(live.Annotations)
	for _, k := range rollingAnnotations {
		delete(t.Annotations, k)
		if v, ok := desired.Annotations[k]; ok {
			if t.Annotations == nil {
				t.Annotations = map[string]string{}
			}
			t.Annotations[k] = v
		}
	}
	if _, had := live.Annotations[resources.ACLFileAnnotation]; !had && !aclUsers {
		delete(t.Annotations, resources.ACLFileAnnotation)
	}
	return t
}

// dryRunQuiet makes quiet's pod template its quietTemplate against the live
// StatefulSet's, and dry-runs applying it.
func (r *ValkeyReconciler) dryRunQuiet(ctx context.Context, valkey *hyperv1.Valkey, existing, quiet *appsv1.StatefulSet) (*appsv1.StatefulSet, error) {
	aclUsers, err := r.hasValkeyUsers(ctx, valkey)
	if err != nil {
		return nil, err
	}
	quiet.Spec.Template = *quietTemplate(valkey, &existing.Spec.Template, &quiet.Spec.Template, aclUsers)
	return r.dryRunApply(ctx, existing, quiet)
}

// dryRunApply returns the StatefulSet as applying sts would leave it, with
// the API server's defaults.
func (r *ValkeyReconciler) dryRunApply(ctx context.Context, existing, sts *appsv1.StatefulSet) (*appsv1.StatefulSet, error) {
	// Fields left with the old manager would not be removed, so the dry run
	// would not show it.
	live := &metav1.PartialObjectMetadata{ObjectMeta: *existing.ObjectMeta.DeepCopy()}
	live.SetGroupVersionKind(appsv1.SchemeGroupVersion.WithKind("StatefulSet"))
	if err := r.adoptLegacyFields(ctx, live); err != nil {
		return nil, err
	}
	u, err := r.applyConfiguration(sts)
	if err != nil {
		return nil, err
	}
	if err := r.Apply(ctx, client.ApplyConfigurationFromUnstructured(u),
		client.FieldOwner(fieldManager), client.ForceOwnership, client.DryRunAll); err != nil {
		return nil, fmt.Errorf("checking StatefulSet %s: %w", client.ObjectKeyFromObject(sts), err)
	}
	stored := &appsv1.StatefulSet{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, stored); err != nil {
		return nil, err
	}
	return stored, nil
}

// changedFields names the fields that differ between two StatefulSet specs,
// for the event: replicas, volumes, containers[valkey].image.
func changedFields(a, b *appsv1.StatefulSetSpec) ([]string, error) {
	// The API server answers with kind and apiVersion on each volume claim
	// template, where the cached StatefulSet has none: that alone is no
	// change, and counting it made every reconcile look like it rolled
	// something.
	a, b = withoutClaimTypeMeta(a), withoutClaimTypeMeta(b)
	if equality.Semantic.DeepEqual(a, b) {
		return nil, nil
	}
	ua, err := runtime.DefaultUnstructuredConverter.ToUnstructured(a)
	if err != nil {
		return nil, err
	}
	ub, err := runtime.DefaultUnstructuredConverter.ToUnstructured(b)
	if err != nil {
		return nil, err
	}
	return diffFields("", ua, ub), nil
}

func withoutClaimTypeMeta(s *appsv1.StatefulSetSpec) *appsv1.StatefulSetSpec {
	if !slices.ContainsFunc(s.VolumeClaimTemplates, func(c corev1.PersistentVolumeClaim) bool { return c.TypeMeta != metav1.TypeMeta{} }) {
		return s
	}
	s = s.DeepCopy()
	for i := range s.VolumeClaimTemplates {
		s.VolumeClaimTemplates[i].TypeMeta = metav1.TypeMeta{}
	}
	return s
}

func diffFields(prefix string, a, b map[string]any) []string {
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	var out []string
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		if equality.Semantic.DeepEqual(a[k], b[k]) {
			continue
		}
		switch k {
		case "template", "spec":
			am, _ := a[k].(map[string]any)
			bm, _ := b[k].(map[string]any)
			out = append(out, diffFields(prefix, am, bm)...)
		case "containers", "initContainers":
			am, bm := byName(a[k]), byName(b[k])
			for name := range bm {
				if am[name] == nil {
					am[name] = nil
				}
			}
			for _, name := range slices.Sorted(maps.Keys(am)) {
				path := fmt.Sprintf("%s%s[%s]", prefix, k, name)
				switch {
				case am[name] == nil:
					out = append(out, path+" added")
				case bm[name] == nil:
					out = append(out, path+" removed")
				default:
					out = append(out, diffFields(path+".", am[name], bm[name])...)
				}
			}
		default:
			out = append(out, prefix+k)
		}
	}
	return out
}

// byName indexes a list of named objects.
func byName(list any) map[string]map[string]any {
	out := map[string]map[string]any{}
	items, _ := list.([]any)
	for _, item := range items {
		if m, ok := item.(map[string]any); ok {
			name, _ := m["name"].(string)
			out[name] = m
		}
	}
	return out
}

// preserveNodesEnv copies VALKEY_NODES from existing into desired when both
// describe a multi-node cluster.
func preserveNodesEnv(existing, desired []corev1.EnvVar) {
	count := func(env []corev1.EnvVar) (int, int) {
		for i, e := range env {
			if e.Name == "VALKEY_NODES" {
				return i, len(strings.Fields(e.Value))
			}
		}
		return -1, 0
	}
	ei, en := count(existing)
	di, dn := count(desired)
	if ei >= 0 && di >= 0 && en > 1 && dn > 1 {
		desired[di].Value = existing[ei].Value
	}
}

// checkStorageSpec compares the storage the spec asks for with the
// StatefulSet's (immutable) volume claim templates. VolumeClaimTemplates
// yields exactly one claim template (a default one when spec.storage is
// unset) or, with emptyDir, none; compare against that rather than
// spec.storage.
func (r *ValkeyReconciler) checkStorageSpec(ctx context.Context, valkey *hyperv1.Valkey, existingSts *appsv1.StatefulSet) error {
	if want := len(resources.VolumeClaimTemplates(valkey)); len(existingSts.Spec.VolumeClaimTemplates) != want {
		return fmt.Errorf("statefulset has %d volume claim templates, expected %d; volume claim templates cannot be updated in a statefulset",
			len(existingSts.Spec.VolumeClaimTemplates), want)
	}
	if valkey.Spec.EmptyDir != nil {
		// No claim template to compare; a sizeLimit or medium change is
		// rolled out with the pod template.
		return nil
	}
	defaultStorageClass, err := r.defaultStorageClass(ctx)
	unknownDefault := apierrors.IsForbidden(err)
	if err != nil && !unknownDefault {
		// The next reconcile may know: skip the check rather than report a
		// mismatch that isn't there.
		log.FromContext(ctx).Error(err, "cannot look up the default storage class; skipping the storage spec check")
		return nil
	}
	currentPVCSpec := existingSts.Spec.VolumeClaimTemplates[0].Spec
	definedPVCSpec := resources.DataClaim(valkey).Spec
	if definedPVCSpec.VolumeMode == nil {
		// The default is Filesystem
		fs := corev1.PersistentVolumeFilesystem
		definedPVCSpec.VolumeMode = &fs
	}
	if unknownDefault && (definedPVCSpec.StorageClassName == nil || currentPVCSpec.StorageClassName == nil) {
		// An operator limited to some namespaces never knows what an unset
		// class stands for. Everything else is still compared.
		definedPVCSpec.StorageClassName, currentPVCSpec.StorageClassName = nil, nil
	}
	if definedPVCSpec.StorageClassName == nil {
		definedPVCSpec.StorageClassName = &defaultStorageClass
	}
	if currentPVCSpec.StorageClassName == nil {
		currentPVCSpec.StorageClassName = &defaultStorageClass
	}
	// Volume claim templates are immutable. On a mismatch keep the existing
	// ones (copied onto the desired StatefulSet) and carry on, so the rest of
	// the spec and cluster initialization still go through; report the
	// difference in a status condition instead of failing the reconcile.
	r.setStorageCondition(ctx, valkey, currentPVCSpec, definedPVCSpec, templateTarget(valkey))
	return nil
}

// dataEmptyDir returns the data volume's emptyDir source, or nil when the
// data volume is a claim.
func dataEmptyDir(sts *appsv1.StatefulSet) *corev1.EmptyDirVolumeSource {
	for _, v := range sts.Spec.Template.Spec.Volumes {
		if v.Name == resources.DataVolumeName {
			return v.EmptyDir
		}
	}
	return nil
}

// defaultStorageClass returns the default storage class for the cluster, or
// "" when there is none.
func (r *ValkeyReconciler) defaultStorageClass(ctx context.Context) (string, error) {
	storageClassList := &storagev1.StorageClassList{}
	if err := r.List(ctx, storageClassList); err != nil {
		return "", fmt.Errorf("listing storage classes: %w", err)
	}
	for _, sc := range storageClassList.Items {
		if sc.Annotations["storageclass.kubernetes.io/is-default-class"] == annotationTrue {
			return sc.Name, nil
		}
	}
	return "", nil
}

// ConditionPVCRetentionPolicyApplied reports whether the StatefulSet stores
// spec.persistentVolumeClaimRetentionPolicy. It is False when the API server
// drops the field (the StatefulSetAutoDeletePVC feature gate is off).
const ConditionPVCRetentionPolicyApplied = "PVCRetentionPolicyApplied"

// setRetentionPolicyCondition records whether the retention policy took
// effect. A True condition is only written to clear an earlier False one, so
// Valkeys that never hit the problem don't gain a condition.
func (r *ValkeyReconciler) setRetentionPolicyCondition(valkey *hyperv1.Valkey, applied bool) {
	existing := meta.FindStatusCondition(valkey.Status.Conditions, ConditionPVCRetentionPolicyApplied)
	if applied && existing == nil {
		return
	}
	cond := metav1.Condition{
		Type:               ConditionPVCRetentionPolicyApplied,
		Status:             metav1.ConditionTrue,
		Reason:             "Applied",
		Message:            "the StatefulSet stores spec.persistentVolumeClaimRetentionPolicy",
		ObservedGeneration: valkey.Generation,
	}
	if !applied {
		cond.Status = metav1.ConditionFalse
		cond.Reason = "NotSupported"
		cond.Message = "the API server dropped the StatefulSet's persistentVolumeClaimRetentionPolicy " +
			"(is the StatefulSetAutoDeletePVC feature gate off?); volume claims are retained"
	}
	if !meta.SetStatusCondition(&valkey.Status.Conditions, cond) {
		return
	}
	if !applied {
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "PVCRetentionPolicyIgnored", "Reconcile", "%s", cond.Message)
	}
}

// ConditionStorageSynced reports whether spec.storage matches the
// StatefulSet's volume claim template, or in the PerNode model the nodes'
// data claims.
const ConditionStorageSynced = "StorageSynced"

// storageTarget is what spec.storage is compared with, as setStorageCondition
// words it.
type storageTarget struct {
	// matches is the condition's message when spec.storage matches.
	matches string
	// reason is the condition's reason when it doesn't.
	reason string
	// differs is the condition's message when it doesn't, and event the
	// Warning event's.
	differs, event string
}

// templateTarget is the shared StatefulSet's volume claim template.
func templateTarget(valkey *hyperv1.Valkey) storageTarget {
	return storageTarget{
		matches: "spec.storage matches the StatefulSet's volume claim template",
		reason:  "VolumeClaimTemplateImmutable",
		differs: "spec.storage differs from the StatefulSet's volume claim template, which cannot be changed; the existing storage is kept",
		event: fmt.Sprintf("spec.storage differs from StatefulSet %s/%s; volume claim templates are immutable, so the existing storage is kept (see operator logs for the diff)",
			valkey.Namespace, valkey.Name),
	}
}

// setStorageCondition records whether spec.storage matches target, which
// isn't changed. The event and log line are emitted only when the condition
// changes, not on every reconcile.
func (r *ValkeyReconciler) setStorageCondition(ctx context.Context, valkey *hyperv1.Valkey, current, defined corev1.PersistentVolumeClaimSpec, target storageTarget) {
	cond := metav1.Condition{
		Type:               ConditionStorageSynced,
		Status:             metav1.ConditionTrue,
		Reason:             "Matches",
		Message:            target.matches,
		ObservedGeneration: valkey.Generation,
	}
	inSync := cmp.Equal(current, defined)
	if !inSync {
		cond.Status = metav1.ConditionFalse
		cond.Reason = target.reason
		cond.Message = target.differs
	}
	if !meta.SetStatusCondition(&valkey.Status.Conditions, cond) {
		return
	}
	if !inSync {
		log.FromContext(ctx).Info(target.differs, "diff", cmp.Diff(current, defined))
		r.Recorder.Eventf(valkey, nil, corev1.EventTypeWarning, "StorageSpecChanged", "Reconcile", "%s", target.event)
	}
}
