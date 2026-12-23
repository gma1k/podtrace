package podworkload

import (
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The workload a pod belongs to, named the one way every podtrace component
// names it: the agent labels its metrics with it, and the operator maps a
// Service's pods onto it, so the two must never disagree.

// Of walks pod.OwnerReferences and returns the
// (kind, name) of the workload that ultimately produced this pod.
func Of(pod *corev1.Pod) (kind, name string) {
	owner := ControllerOwnerRef(pod.OwnerReferences)
	if owner == nil {
		return "Pod", pod.Name
	}
	if owner.Kind == "ReplicaSet" {
		if deployment, ok := DeploymentFromReplicaSet(owner.Name); ok {
			return "Deployment", deployment
		}
		return "ReplicaSet", owner.Name
	}
	if owner.Kind == "Job" {
		if cronJob, ok := CronJobFromJob(owner.Name, pod.CreationTimestamp.Time); ok {
			return "CronJob", cronJob
		}
		return "Job", owner.Name
	}
	return owner.Kind, owner.Name
}

const cronJobNameMaxLength = 52

// firstScheduledMinute is the earliest suffix the CronJob controller that
// names Jobs by scheduled minute can have written: the controller arrived in
// Kubernetes 1.20 (December 2020), and the seconds-based one before it was
// removed in 1.23, below the supported floor.
var firstScheduledMinute = time.Date(2020, time.December, 1, 0, 0, 0, 0, time.UTC).Unix() / 60

// CronJobFromJob strips the scheduled-time suffix the CronJob controller
// appends to the Jobs it creates (<cronjob>-<minutes since the epoch>), so
// every run of one CronJob is the same workload rather than a new one per
// run. A run is scheduled no later than its pod is created, so a suffix past
// createdAt (or past now, when createdAt is unknown) is a build number or a
// timestamp in other units, not a schedule, and so is one from before the
// controller existed, such as a YYYYMMDD date.
func CronJobFromJob(jobName string, createdAt time.Time) (string, bool) {
	idx := strings.LastIndex(jobName, "-")
	if idx < 1 || idx > cronJobNameMaxLength {
		return "", false
	}
	if createdAt.IsZero() {
		createdAt = time.Now()
	}
	if !isScheduledMinute(jobName[idx+1:], createdAt.Unix()/60) {
		return "", false
	}
	return jobName[:idx], true
}

// isScheduledMinute matches a scheduled time in minutes, written without a
// leading zero as a formatted integer always is, between the controller's
// first run and latestMinute.
func isScheduledMinute(s string, latestMinute int64) bool {
	if len(s) < 8 || len(s) > 9 || s[0] == '0' {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	minute, err := strconv.ParseInt(s, 10, 64)
	return err == nil && minute >= firstScheduledMinute && minute <= latestMinute
}

// ControllerOwnerRef returns the OwnerReference flagged as the
// controller.
func ControllerOwnerRef(refs []metav1.OwnerReference) *metav1.OwnerReference {
	for i := range refs {
		ref := &refs[i]
		if ref.Controller != nil && *ref.Controller {
			return ref
		}
	}
	return nil
}

// DeploymentFromReplicaSet strips the kubernetes-controller-manager
// pod-template-hash suffix from a ReplicaSet name.
func DeploymentFromReplicaSet(rsName string) (string, bool) {
	idx := strings.LastIndex(rsName, "-")
	if idx < 1 || idx == len(rsName)-1 {
		return "", false
	}
	suffix := rsName[idx+1:]
	if !isPodTemplateHash(suffix) {
		return "", false
	}
	return rsName[:idx], true
}

// isPodTemplateHash matches the alphabet kube-controller-manager
// uses for the ReplicaSet pod-template-hash suffix.
func isPodTemplateHash(s string) bool {
	if len(s) < 5 || len(s) > 12 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
		case c == 'b', c == 'c', c == 'd':
		case c == 'f', c == 'g', c == 'h':
		case c == 'j', c == 'k', c == 'm', c == 'n':
		case c >= 'p' && c <= 't':
		case c == 'v', c == 'w', c == 'x', c == 'y', c == 'z':
		default:
			return false
		}
	}
	return true
}
