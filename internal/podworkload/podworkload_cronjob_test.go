package podworkload

import (
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var createdAt = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func jobPod(jobName string) *corev1.Pod {
	return jobPodCreatedAt(jobName, createdAt)
}

func jobPodCreatedAt(jobName string, created time.Time) *corev1.Pod {
	controller := true
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Name:              jobName + "-x7k2p",
		CreationTimestamp: metav1.NewTime(created),
		OwnerReferences: []metav1.OwnerReference{
			{Kind: "Job", Name: jobName, Controller: &controller},
		},
	}}
}

func TestEveryRunOfACronJobIsTheSameWorkload(t *testing.T) {
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	seen := map[string]bool{}
	for run := range 1440 {
		scheduled := start.Add(time.Duration(run) * time.Minute)
		minutes := scheduled.Unix() / 60
		kind, name := Of(jobPodCreatedAt("report-every-minute-"+strconv.FormatInt(minutes, 10), scheduled.Add(2*time.Second)))
		seen[kind+"/"+name] = true
	}
	if len(seen) != 1 || !seen["CronJob/report-every-minute"] {
		t.Fatalf("a day of runs produced workloads %v, want only CronJob/report-every-minute", seen)
	}
}

func TestCronJobFromJob(t *testing.T) {
	longest := strings.Repeat("a", cronJobNameMaxLength)
	now := strconv.FormatInt(createdAt.Unix()/60, 10)
	cases := []struct {
		job      string
		want     string
		wantFold bool
	}{
		{"nightly-29412345", "nightly", true},
		{"nightly-" + now, "nightly", true},
		{"nightly-26779680", "nightly", true},
		{longest + "-29412345", longest, true},
		{longest + "a-29412345", "", false},
		{"nightly-26779679", "", false},
		{"nightly-" + strconv.FormatInt(createdAt.Unix()/60+1, 10), "", false},
		{"db-migrate-20261210", "", false},
		{"backup-1733788800", "", false},
		{"legacy-1764756000", "", false},
		{"build-123456789", "", false},
		{"api-12345678", "", false},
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
		got, ok := CronJobFromJob(c.job, createdAt)
		if ok != c.wantFold || got != c.want {
			t.Errorf("CronJobFromJob(%q) = %q, %v; want %q, %v", c.job, got, ok, c.want, c.wantFold)
		}
	}
}

func TestCronJobFromJobWithoutCreationTimeUsesNow(t *testing.T) {
	current := strconv.FormatInt(time.Now().Unix()/60, 10)
	if got, ok := CronJobFromJob("nightly-"+current, time.Time{}); !ok || got != "nightly" {
		t.Fatalf("got %q, %v; want nightly, true", got, ok)
	}
	future := strconv.FormatInt(time.Now().Add(24*time.Hour).Unix()/60, 10)
	if _, ok := CronJobFromJob("nightly-"+future, time.Time{}); ok {
		t.Fatalf("a suffix a day ahead of now folded into a CronJob")
	}
}

func TestDatedJobsStayDistinctWorkloads(t *testing.T) {
	first, second := jobPod("x-20261210"), jobPod("x-20261211")
	firstKind, firstName := Of(first)
	secondKind, secondName := Of(second)
	if firstKind != "Job" || secondKind != "Job" || firstName == secondName {
		t.Fatalf("got %s/%s and %s/%s, want two distinct Jobs", firstKind, firstName, secondKind, secondName)
	}
}

func TestAJobNotMadeByACronJobKeepsItsOwnName(t *testing.T) {
	kind, name := Of(jobPod("db-migrate-7"))
	if kind != "Job" || name != "db-migrate-7" {
		t.Fatalf("got %s/%s, want Job/db-migrate-7", kind, name)
	}
}
