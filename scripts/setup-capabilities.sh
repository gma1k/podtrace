#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BINARY="${1:-${PROJECT_ROOT}/bin/podtrace}"

REQUIRED_CAPS="cap_bpf,cap_perfmon,cap_sys_admin,cap_net_admin"
REQUIRED_CAPS+=",cap_sys_resource,cap_sys_ptrace"

# File capabilities apply to whoever executes the file, so only the owner
# (and, with PODTRACE_GROUP, that group) may execute it.
PODTRACE_GROUP="${PODTRACE_GROUP:-}"

usage() {
	echo "Usage: sudo [PODTRACE_GROUP=<group>] $0 [path-to-podtrace-binary]" >&2
	echo "Default binary: ${PROJECT_ROOT}/bin/podtrace" >&2
	echo "The binary becomes mode 0700, or 0750 with group" \
		"PODTRACE_GROUP when it is set." >&2
}

check_binary_exists() {
	if [[ -L "${BINARY}" ]]; then
		echo "Error: ${BINARY} is a symlink;" \
			"refusing to grant capabilities to a symlink target" >&2
		exit 1
	fi

	if [[ ! -f "${BINARY}" ]]; then
		echo "Error: ${BINARY} not found" >&2
		echo "Build it first with: make build" >&2
		exit 1
	fi

	if [[ ! -x "${BINARY}" ]]; then
		echo "Error: ${BINARY} is not executable" >&2
		exit 1
	fi
}

# Group write is safe only when the group is the owner's own private group
# (the Debian/Ubuntu default with umask 002): no one else is in it.
PRIVATE_GID=""

find_private_gid() {
	local owner="$1" entry name gid members
	entry="$(getent group "${owner}" || true)"
	[[ -n "${entry}" ]] || return 0
	IFS=: read -r name _ gid members <<<"${entry}"
	[[ "${name}" == "${owner}" ]] || return 0
	if [[ -z "${members}" || "${members}" == "${owner}" ]]; then
		PRIVATE_GID="${gid}"
	fi
}

OTHERS_CAN_WRITE=0

check_others_can_write() {
	local mode gid
	mode="$(stat -c '%a' "$1")"
	gid="$(stat -c '%g' "$1")"
	OTHERS_CAN_WRITE=0
	if ((8#${mode} & 8#002)); then
		OTHERS_CAN_WRITE=1
	elif ((8#${mode} & 8#020)) && [[ "${gid}" != "${PRIVATE_GID}" ]]; then
		OTHERS_CAN_WRITE=1
	fi
	if [[ -d "$1" ]] && ((8#${mode} & 8#1000)); then
		OTHERS_CAN_WRITE=0
	fi
}

check_binary_not_replaceable() {
	local dir owner
	owner="$(stat -c '%U' "${BINARY}")"
	find_private_gid "${owner}"

	check_others_can_write "${BINARY}"
	if ((OTHERS_CAN_WRITE)); then
		echo "Error: ${BINARY} is writable by other users;" \
			"another user could change it (chmod go-w)" >&2
		exit 1
	fi

	dir="$(cd "$(dirname "${BINARY}")" && pwd -P)"
	while :; do
		check_others_can_write "${dir}"
		if ((OTHERS_CAN_WRITE)); then
			echo "Error: ${dir} is writable by other users;" \
				"another user could replace ${BINARY}" >&2
			exit 1
		fi
		[[ "${dir}" == "/" ]] && break
		dir="$(dirname "${dir}")"
	done
}

check_group() {
	[[ -n "${PODTRACE_GROUP}" ]] || return 0
	if ! getent group "${PODTRACE_GROUP}" >/dev/null; then
		echo "Error: group ${PODTRACE_GROUP} does not exist" >&2
		exit 1
	fi
}

restrict_execution() {
	if [[ -L "${BINARY}" ]]; then
		echo "Error: ${BINARY} became a symlink; aborting" >&2
		exit 1
	fi

	if [[ -n "${PODTRACE_GROUP}" ]]; then
		chgrp "${PODTRACE_GROUP}" "${BINARY}"
		chmod 0750 "${BINARY}"
	else
		chmod 0700 "${BINARY}"
	fi
}

check_root() {
	if [[ ${EUID} -ne 0 ]]; then
		echo "Error: This script must be run as root (use sudo)" >&2
		exit 1
	fi
}

set_capabilities() {
	echo "Setting capabilities on ${BINARY}..."
	echo "Capabilities: ${REQUIRED_CAPS}"
	echo ""

	if ! command -v setcap &>/dev/null; then
		echo "Error: setcap command not found. Install libcap2-bin package." >&2
		exit 1
	fi

	if [[ -L "${BINARY}" ]]; then
		echo "Error: ${BINARY} became a symlink before capabilities" \
			"were set; aborting" >&2
		exit 1
	fi

	if ! setcap "${REQUIRED_CAPS}+ep" "${BINARY}"; then
		echo "Error: Failed to set capabilities" >&2
		exit 1
	fi
}

verify_capabilities() {
	if ! command -v getcap &>/dev/null; then
		echo "Warning: getcap command not found, cannot verify capabilities" >&2
		return 0
	fi

	local current_caps
	current_caps=$(getcap "${BINARY}" 2>/dev/null || echo "")

	if [[ -z "${current_caps}" ]]; then
		echo "Error: Failed to verify capabilities were set" >&2
		exit 1
	fi

	local cap missing=() wanted=()
	IFS=',' read -ra wanted <<<"${REQUIRED_CAPS}"
	for cap in "${wanted[@]}"; do
		[[ "${current_caps}" == *"${cap}"* ]] || missing+=("${cap}")
	done
	if [[ ${#missing[@]} -gt 0 ]]; then
		echo "Error: capabilities missing after setcap: ${missing[*]}" >&2
		echo "  getcap reports: ${current_caps}" >&2
		exit 1
	fi

	echo "Verified capabilities:"
	echo "  ${current_caps}"
	echo ""
}

print_success_message() {
	echo "Capabilities set on ${BINARY}"
	if [[ -n "${PODTRACE_GROUP}" ]]; then
		echo "Only its owner and group ${PODTRACE_GROUP} can run it."
	else
		local owner
		owner="$(stat -c '%U' "${BINARY}")"
		echo "Only its owner, ${owner}, can run it." \
			"Set PODTRACE_GROUP to share it with a group."
	fi
}

main() {
	if [[ $# -gt 1 || "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
		usage
		[[ $# -gt 1 ]] && exit 2
		exit 0
	fi
	check_binary_exists
	check_root
	check_group
	check_binary_not_replaceable
	restrict_execution
	set_capabilities
	verify_capabilities
	print_success_message
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
	main "$@"
fi
