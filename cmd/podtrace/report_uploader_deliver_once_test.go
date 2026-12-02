package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/reportsink/objectstore"
)

type uploaderSandbox struct {
	puts        *atomic.Int32
	report      string
	delivered   string
	termination string
}

func newUploaderSandbox(t *testing.T, status int) uploaderSandbox {
	t.Helper()
	puts := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		puts.Add(1)
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	writeCredentialsDir(t, map[string]string{
		"access_key_id":     "AKIATEST",
		"secret_access_key": "secret",
		"endpoint":          srv.URL,
		"force_path_style":  "true",
	})
	t.Setenv(objectstore.EnvAllowAmbientCredentials, "")
	t.Setenv("HOSTNAME", "pts-session-pod")

	dir := t.TempDir()
	sb := uploaderSandbox{
		puts:        puts,
		report:      filepath.Join(dir, "report.txt"),
		delivered:   filepath.Join(dir, "report-delivered.txt"),
		termination: filepath.Join(dir, "termination-log"),
	}
	if err := os.WriteFile(sb.report, []byte("report body"), 0o644); err != nil {
		t.Fatal(err)
	}
	origHint, origDelivered, origTermination := keyHintStateFile, deliveredStateFile, terminationLogPath
	keyHintStateFile = filepath.Join(dir, "hint")
	deliveredStateFile = sb.delivered
	terminationLogPath = sb.termination
	t.Cleanup(func() {
		keyHintStateFile, deliveredStateFile, terminationLogPath = origHint, origDelivered, origTermination
	})
	return sb
}

func (sb uploaderSandbox) options() reportUploaderOptions {
	return reportUploaderOptions{
		ReportFile:    sb.report,
		ReportToSpec:  "s3://bucket/reports/fixed.txt",
		WatchInterval: 10 * time.Millisecond,
	}
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(raw)
}

func TestTheUploaderDeliversOnceAndStaysUpUntilShutdown(t *testing.T) {
	sb := newUploaderSandbox(t, http.StatusOK)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runReportUploader(ctx, sb.options()) }()

	deadline := time.Now().Add(5 * time.Second)
	for sb.puts.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case err := <-done:
		t.Fatalf("the uploader exited after delivering (err=%v); kubelet would restart it and upload again", err)
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("shutdown after delivery returned %v, want nil", err)
	}
	if got := sb.puts.Load(); got != 1 {
		t.Errorf("report uploaded %d times, want once", got)
	}
	if got := readFileString(t, sb.delivered); got != "s3://bucket/reports/fixed.txt" {
		t.Errorf("delivered marker = %q, want the resolved location", got)
	}
	if got := readFileString(t, sb.termination); got != "s3://bucket/reports/fixed.txt" {
		t.Errorf("termination message = %q, want the resolved location", got)
	}
}

func TestARestartedUploaderDoesNotUploadAgain(t *testing.T) {
	sb := newUploaderSandbox(t, http.StatusOK)
	if err := os.WriteFile(sb.delivered, []byte("s3://bucket/reports/fixed.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	if err := runReportUploader(ctx, sb.options()); err != nil {
		t.Fatalf("restarted uploader returned %v", err)
	}
	if got := sb.puts.Load(); got != 0 {
		t.Errorf("a restarted uploader uploaded the report %d more time(s)", got)
	}
	if got := readFileString(t, sb.termination); got != "s3://bucket/reports/fixed.txt" {
		t.Errorf("termination message = %q; a restart's fresh termination log would read as a failed upload", got)
	}
}

func TestAFailedUploadExitsSoKubeletRetriesIt(t *testing.T) {
	sb := newUploaderSandbox(t, http.StatusForbidden)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := runReportUploader(ctx, sb.options()); err == nil {
		t.Fatal("a failed upload must exit non-zero so kubelet retries it")
	}
	if _, err := os.Stat(sb.delivered); !os.IsNotExist(err) {
		t.Errorf("a failed upload was recorded as delivered (stat err=%v)", err)
	}
}

func TestDeliveryBookkeepingToleratesAnUnwritableVolume(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent", "file")
	origDelivered, origTermination := deliveredStateFile, terminationLogPath
	deliveredStateFile, terminationLogPath = missing, missing
	t.Cleanup(func() { deliveredStateFile, terminationLogPath = origDelivered, origTermination })

	persistDeliveredLocation("s3://bucket/k")
	writeUploaderTerminationMessage("s3://bucket/k")
	writeUploaderTerminationMessage("")
	if _, ok := readDeliveredLocation(); ok {
		t.Error("an unwritable volume was read back as delivered")
	}
}

func fakeConfigMapAPI(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`)
		case http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"kind":"ConfigMap","apiVersion":"v1","metadata":{"name":"name","namespace":"ns"}}`)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	kubeconfig := filepath.Join(t.TempDir(), "kubeconfig")
	content := "apiVersion: v1\nkind: Config\nclusters:\n- name: fake\n  cluster:\n    server: " + srv.URL +
		"\ncontexts:\n- name: fake\n  context:\n    cluster: fake\n    user: fake\ncurrent-context: fake\nusers:\n- name: fake\n  user:\n    token: t\n"
	if err := os.WriteFile(kubeconfig, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return kubeconfig
}

func TestAConfigMapDeliveryIsDeliveredWithoutALocation(t *testing.T) {
	t.Setenv("KUBECONFIG", fakeConfigMapAPI(t))
	report := filepath.Join(t.TempDir(), "report.txt")
	if err := os.WriteFile(report, []byte("report body"), 0o644); err != nil {
		t.Fatal(err)
	}

	location, delivered, err := uploadIfPresent(context.Background(), reportUploaderOptions{
		ReportFile:   report,
		ReportToSpec: "configmap/ns/name",
	})
	if err != nil || !delivered || location != "" {
		t.Errorf("got (%q, %v, %v), want delivered with no location", location, delivered, err)
	}
}

func TestAnUnreadableReportIsNotTakenAsMissing(t *testing.T) {
	_, delivered, err := uploadIfPresent(context.Background(), reportUploaderOptions{
		ReportFile:   t.TempDir(),
		ReportToSpec: "configmap/ns/name",
	})
	if err == nil || delivered {
		t.Errorf("got delivered=%v err=%v; a report that cannot be read must fail the upload", delivered, err)
	}
}
