package podworkload

import (
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func jobPod(jobName string) *corev1.Pod {
	controller := true
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name: jobName + "-x7k2p",
		OwnerReferences: []metav1.OwnerReference{
			{Kind: "Job", Name: jobName, Controller: &controller},
		},
	}}
}

func TestEveryRunOfACronJobIsTheSameWorkload(t *testing.T) {
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	seen := map[string]bool{}
	for run := range 1440 {
		minutes := start.Add(time.Duration(run)*time.Minute).Unix() / 60
		kind, name := Of(jobPod("report-every-minute-" + strconv.FormatInt(minutes, 10)))
		seen[kind+"/"+name] = true
	}
	if len(seen) != 1 || !seen["CronJob/report-every-minute"] {
		t.Fatalf("a day of runs produced workloads %v, want only CronJob/report-every-minute", seen)
	}
}

func TestCronJobFromJob(t *testing.T) {
	longest := strings.Repeat("a", cronJobNameMaxLength)
	cases := []struct {
		job      string
		want     string
		wantFold bool
	}{
		{"nightly-29412345", "nightly", true},
		{"nightly-backup-294123456", "nightly-backup", true},
		{"legacy-1764756000", "legacy", true},
		{longest + "-29412345", longest, true},
		{longest + "a-29412345", "", false},
		{"migrate-2", "", false},
		{"migrate-1234567", "", false},
		{"migrate-12345678901", "", false},
		{"migrate-01234567", "", false},
		{"migrate-2941234a", "", false},
		{"29412345", "", false},
		{"-29412345", "", false},
		{"trailing-", "", false},
	}
	for _, c := range cases {
		got, ok := CronJobFromJob(c.job)
		if ok != c.wantFold || got != c.want {
			t.Errorf("CronJobFromJob(%q) = %q, %v; want %q, %v", c.job, got, ok, c.want, c.wantFold)
		}
	}
}

func TestAJobNotMadeByACronJobKeepsItsOwnName(t *testing.T) {
	kind, name := Of(jobPod("db-migrate-7"))
	if kind != "Job" || name != "db-migrate-7" {
		t.Fatalf("got %s/%s, want Job/db-migrate-7", kind, name)
	}
}
