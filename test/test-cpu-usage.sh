#!/bin/bash
# Specific test script for CPU usage functionality

set -e

NAMESPACE="podtrace-test"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR source=e2e/kube-context-guard.sh
source "${SCRIPT_DIR}/e2e/kube-context-guard.sh"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m'

print_header() {
	echo -e "${BLUE}=== CPU Usage Functionality Test ===${NC}"
	echo ""
}

check_dependencies() {
	if ! command -v kubectl &>/dev/null; then
		echo -e "${RED}Error: kubectl is not installed${NC}"
		exit 1
	fi

	if ! kubectl cluster-info &>/dev/null; then
		echo -e "${RED}Error: Cannot connect to Kubernetes cluster${NC}"
		exit 1
	fi

	if [[ ! -f "${PROJECT_ROOT}/bin/podtrace" ]]; then
		echo -e "${RED}Error: podtrace binary not found. Run 'make build' first.${NC}"
		exit 1
	fi
}

setup_test_environment() {
	echo -e "${YELLOW}[1/4] Setting up test pods...${NC}"
	"${SCRIPT_DIR}/setup-test-pods.sh" >/dev/null 2>&1
}

wait_for_pods() {
	echo -e "${YELLOW}[2/4] Waiting for pods to be ready...${NC}"
	local max_attempts=30
	local attempt=0

	while [[ "${attempt}" -lt "${max_attempts}" ]]; do
		local phases
		phases=$(kubectl get pods -n "${NAMESPACE}" -o jsonpath='{.items[*].status.phase}' 2>/dev/null || true)
		case "${phases}" in
		*Running*)
			echo -e "${GREEN}Pods are ready${NC}"
			sleep 3
			return 0
			;;
		*) ;;
		esac
		attempt=$((attempt + 1))
		sleep 2
	done

	echo -e "${RED}Timeout waiting for pods${NC}"
	return 1
}

diagnose() {
	local pod_name="$1" duration="$2"
	sudo env "KUBECONFIG=${KUBECONFIG}" \
		"${PROJECT_ROOT}/bin/podtrace" -n "${NAMESPACE}" \
		"${pod_name}" --diagnose "${duration}" 2>&1
}

# The report's process rows: PID 42 (nginx):  1.3% CPU (0.13s / 10.00s)
readonly PROCESS_ROW='PID [0-9]+ \(.*\): +<?[0-9]+(\.[0-9]+)?% CPU'

test_cpu_section() {
	local pod_name="$1" output="$2"

	if ! grep -q "^CPU Usage by Process:" <<<"${output}"; then
		echo -e "${RED}✗ ${pod_name}: no CPU Usage by Process section${NC}"
		echo "${output}"
		return 1
	fi
	echo -e "${GREEN}✓ ${pod_name}: CPU Usage by Process section found${NC}"
	grep -A 15 "^CPU Usage by Process:" <<<"${output}"
}

test_processes_listed() {
	local pod_name="$1" output="$2" count

	count=$(grep -cE "${PROCESS_ROW}" <<<"${output}" || true)
	if [[ "${count}" -eq 0 ]]; then
		echo -e "${RED}✗ ${pod_name}: no process has a CPU share${NC}"
		return 1
	fi
	echo -e "${GREEN}✓ ${pod_name}: ${count} process(es) listed${NC}"
}

# A process can use every CPU of its node, so the bound is 100% per CPU. kind
# nodes share this machine's CPUs.
test_percentages_valid() {
	local pod_name="$1" output="$2" cpus limit invalid

	cpus=$(nproc)
	limit=$((cpus * 100))
	invalid=$(grep -oE "${PROCESS_ROW}" <<<"${output}" |
		grep -oE '[0-9]+(\.[0-9]+)?% CPU$' |
		awk -v limit="${limit}" '$1 + 0 > limit { print $1 }' || true)
	if [[ -n "${invalid}" ]]; then
		echo -e "${RED}✗ ${pod_name}: above ${limit}%: ${invalid}${NC}"
		return 1
	fi
	echo -e "${GREEN}✓ ${pod_name}: every percentage is at most ${limit}%${NC}"
}

# Runs on every exit, so an aborted run leaves no test pods behind either.
finish() {
	local status=$?
	echo -e "${YELLOW}[4/4] Cleaning up...${NC}"
	"${SCRIPT_DIR}/cleanup-test-pods.sh" >/dev/null 2>&1 || true
	remove_e2e_kubeconfig
	exit "${status}"
}

main() {
	local pod_name output failures=0

	print_header
	check_dependencies
	require_kind_context
	trap finish EXIT
	setup_test_environment
	wait_for_pods

	echo -e "${YELLOW}[3/4] Running CPU usage tests...${NC}"
	for pod_name in nginx-test busybox-test; do
		echo ""
		echo -e "${BLUE}Tracing ${pod_name}...${NC}"
		if ! output=$(diagnose "${pod_name}" 15s); then
			echo -e "${RED}✗ ${pod_name}: podtrace failed${NC}"
			echo "${output}"
			failures=$((failures + 1))
			continue
		fi
		test_cpu_section "${pod_name}" "${output}" ||
			failures=$((failures + 1))
		test_percentages_valid "${pod_name}" "${output}" ||
			failures=$((failures + 1))
		# nginx may well be idle; the busybox pod runs a command every
		# few seconds.
		if [[ "${pod_name}" == busybox-test ]]; then
			test_processes_listed "${pod_name}" "${output}" ||
				failures=$((failures + 1))
		fi
	done

	echo ""
	if [[ "${failures}" -ne 0 ]]; then
		echo -e "${RED}=== ${failures} check(s) failed ===${NC}"
		return 1
	fi
	echo -e "${GREEN}=== All CPU usage checks passed ===${NC}"
}

main "$@"
