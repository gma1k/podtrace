package main

import (
	"context"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/gma1k/podtrace/internal/reportsink"
)

const oversizedReport = reportsink.MaxObjectBytes + 1

func TestAnOversizedConfigMapReportIsShortenedToFit(t *testing.T) {
	client := fake.NewSimpleClientset()
	report := strings.Repeat("line\n", oversizedReport/5+1)
	for _, key := range []string{"report-a.txt", "report-b.txt"} {
		if err := upsertReportConfigMap(context.Background(), client, "ns", "r", key, report); err != nil {
			t.Fatal(err)
		}
		cm, err := client.CoreV1().ConfigMaps("ns").Get(context.Background(), "r", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		total := 0
		for _, value := range cm.Data {
			total += len(value)
		}
		if total > reportsink.MaxObjectBytes || !strings.Contains(cm.Data[key], "[report truncated") {
			t.Errorf("after %s the ConfigMap holds %d bytes; noted = %v", key, total, strings.Contains(cm.Data[key], "[report truncated"))
		}
	}
}

func TestBinaryDataInTheConfigMapCountsTowardsTheLimit(t *testing.T) {
	client := fake.NewSimpleClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "ns"},
		BinaryData: map[string][]byte{"blob": make([]byte, 600_000)},
	})
	if err := upsertReportConfigMap(context.Background(), client, "ns", "r", "report.txt", strings.Repeat("line\n", 120_000)); err != nil {
		t.Fatal(err)
	}
	cm, err := client.CoreV1().ConfigMaps("ns").Get(context.Background(), "r", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if total := len(cm.Data["report.txt"]) + 600_000; total > reportsink.MaxObjectBytes {
		t.Errorf("the ConfigMap holds %d bytes", total)
	}
}

func TestAnOversizedSecretReportIsShortenedToFit(t *testing.T) {
	client := fake.NewSimpleClientset()
	report := strings.Repeat("line\n", oversizedReport/5+1)
	for range 2 {
		if err := upsertReportSecret(context.Background(), client, "ns", "r", "report.txt", report); err != nil {
			t.Fatal(err)
		}
		secret, err := client.CoreV1().Secrets("ns").Get(context.Background(), "r", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if size := len(secret.Data["report.txt"]); size > reportsink.MaxObjectBytes || size < reportsink.MaxObjectBytes-1024 {
			t.Errorf("the Secret holds %d bytes, want just under %d", size, reportsink.MaxObjectBytes)
		}
	}
}
