#!/bin/bash
#
# with-kind-context.sh — run a command against the current kube context
# only when it is a kind cluster, with KUBECONFIG pinned to that one
# context for the whole run. A context switch in another shell during the
# run then cannot redirect it to another cluster.
#
# Usage: test/e2e/with-kind-context.sh <command> [args...]
# Set PODTRACE_E2E_CONTEXT=<context> to allow a context that is not kind.

set -euo pipefail

# shellcheck source-path=SCRIPTDIR source=kube-context-guard.sh
source "$(dirname "${BASH_SOURCE[0]}")/kube-context-guard.sh"

main() {
	if [[ $# -eq 0 ]]; then
		printf 'Usage: %s <command> [args...]\n' "${0##*/}" >&2
		exit 2
	fi
	require_kind_context
	trap remove_e2e_kubeconfig EXIT
	local status=0
	"$@" || status=$?
	exit "${status}"
}

main "$@"
