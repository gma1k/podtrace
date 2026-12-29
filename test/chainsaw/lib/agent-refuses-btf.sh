#!/bin/sh
#
# agent-refuses-btf.sh <blob-file-name> [tracerconfig] [timeout-seconds]
#
# Wait until an agent that was told to load the named BTF blob has refused
# it: its own log says btf_unavailable, and it stays unready.
#
# A DaemonSet that is short of ready pods proves nothing here, because any
# rollout causes that. So this looks only at pods whose spec names the blob,
# and fails as soon as one of them is Ready: that agent ignored the file.
set -eu

blob="$1"
tc="${2:-default}"
timeout="${3:-240}"
polls_after_refusal=5
started=$(date +%s)
deadline=$((started + timeout))

ns=$(kubectl get tracerconfig "${tc}" -o jsonpath='{.spec.systemNamespace}')
ns="${ns:-podtrace-system}"

btf_env='{.spec.containers[0].env[?(@.name=="PODTRACE_BTF_FILE")].value}'
ready_status='{.status.conditions[?(@.type=="Ready")].status}'
row="{.metadata.name},${btf_env},${ready_status}"
rows="{range .items[*]}${row}{\"\\n\"}{end}"

unready=0
now=${started}
while [ "${now}" -lt "${deadline}" ]; do
	pods=$(kubectl -n "${ns}" get pods -l "podtrace.io/tracer-config=${tc}" \
		-o jsonpath="${rows}" || true)
	refused=""
	for pod in ${pods}; do
		name="${pod%%,*}"
		fields="${pod#*,}"
		file="${fields%,*}"
		ready="${fields##*,}"
		[ "${file##*/}" = "${blob}" ] || continue
		if [ "${ready}" = True ]; then
			echo "FAIL: agent ${name} is Ready although ${blob} cannot be" \
				"loaded, so the supplied file is ignored" >&2
			exit 1
		fi
		log=$(kubectl -n "${ns}" logs "${name}" 2>/dev/null || true)
		case "${log}" in
		*'"reason":"btf_unavailable"'*) refused="${name}" ;;
		*) ;;
		esac
	done
	if [ -n "${refused}" ]; then
		unready=$((unready + 1))
		if [ "${unready}" -ge "${polls_after_refusal}" ]; then
			echo "agent ${refused} refused ${blob} and stays unready"
			exit 0
		fi
	fi
	sleep "${POLL_SECONDS:-2}"
	now=$(date +%s)
done

echo "FAIL: no agent reported that it cannot load ${blob} within ${timeout}s" >&2
kubectl -n "${ns}" get pods -l "podtrace.io/tracer-config=${tc}" -o wide >&2 ||
	true
exit 1
