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

package resources

import (
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	hyperv1 "hyperspike.io/valkey-operator/api/v1"
)

// VolumeClaimTemplates returns the StatefulSet's claim templates: the data
// volume, or none when it is an emptyDir.
func VolumeClaimTemplates(valkey *hyperv1.Valkey) []corev1.PersistentVolumeClaim {
	if valkey.Spec.EmptyDir != nil {
		return nil
	}
	return []corev1.PersistentVolumeClaim{DataClaim(valkey)}
}

func DataClaim(valkey *hyperv1.Valkey) corev1.PersistentVolumeClaim {
	pv := corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Name:   DataVolumeName,
			Labels: Labels(valkey),
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{
				"ReadWriteOnce",
			},
			Resources: corev1.VolumeResourceRequirements{
				Requests: corev1.ResourceList{
					"storage": func(s string) resource.Quantity { return resource.MustParse(s) }(DefaultVolumeSize),
				},
			},
		},
	}
	if valkey.Spec.Storage != nil {
		pv = *valkey.Spec.Storage.DeepCopy() // labels and defaults are added below
		pv.ObjectMeta.Name = DataVolumeName  //nolint:staticcheck
		if pv.ObjectMeta.Labels == nil {     //nolint:staticcheck
			pv.ObjectMeta.Labels = Labels(valkey) //nolint:staticcheck
		} else {
			for k, v := range Labels(valkey) {
				pv.ObjectMeta.Labels[k] = v //nolint:staticcheck
			}
		}
		if len(pv.Spec.AccessModes) == 0 {
			pv.Spec.AccessModes = []corev1.PersistentVolumeAccessMode{
				"ReadWriteOnce",
			}
		}
		if pv.Spec.Resources.Requests == nil {
			pv.Spec.Resources.Requests = corev1.ResourceList{}
		}
		_, ok := pv.Spec.Resources.Requests["storage"]
		if !ok {
			pv.Spec.Resources.Requests["storage"] = func(s string) resource.Quantity { return resource.MustParse(s) }(DefaultVolumeSize)
		}
	}
	return pv
}

// RetentionPolicy maps spec.persistentVolumeClaimRetentionPolicy onto the
// StatefulSet's, filling in Retain for an unset field.
func RetentionPolicy(valkey *hyperv1.Valkey) *appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy {
	p := valkey.Spec.PersistentVolumeClaimRetentionPolicy
	if p == nil || valkey.Spec.EmptyDir != nil {
		return nil
	}
	return NormalizeRetentionPolicy(&appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy{
		WhenDeleted: p.WhenDeleted,
		WhenScaled:  p.WhenScaled,
	})
}

// NormalizeRetentionPolicy spells out the API server's defaults (Retain for
// both), so an unset policy compares equal to the one the server stores.
func NormalizeRetentionPolicy(p *appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy) *appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy {
	out := &appsv1.StatefulSetPersistentVolumeClaimRetentionPolicy{
		WhenDeleted: appsv1.RetainPersistentVolumeClaimRetentionPolicyType,
		WhenScaled:  appsv1.RetainPersistentVolumeClaimRetentionPolicyType,
	}
	if p != nil && p.WhenDeleted != "" {
		out.WhenDeleted = p.WhenDeleted
	}
	if p != nil && p.WhenScaled != "" {
		out.WhenScaled = p.WhenScaled
	}
	return out
}
