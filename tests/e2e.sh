#!/bin/bash
# End-to-end test of the broker with examples/fake_monitor (emulated LXC monitor).
#
# Runs inside an unprivileged container. There the final ioctl fails with EPERM,
# so a permitted request shows up as "FAILED" (the broker reached the apply step)
# and a rejected one as "DENIED". On a host a permitted request logs "APPLIED".
#
# Build first:
#   cargo build --release --bins --examples
#   cargo build --release --bins --examples --features insecure-test --target-dir target-test
set -u

PROJECT_DIR="$(cd "$(dirname "${0}")/.." && pwd)"
TEST_DIR="${TEST_DIR:-/tmp/lxc-immutable-broker-e2e}"
SOCKET_PATH="${TEST_DIR}/broker.sock"
CONFIG_PATH="${TEST_DIR}/broker.conf"
LXC_PATH="${TEST_DIR}/lxc"
BROKER_LOG="${TEST_DIR}/broker.log"
BROKER_PID=""
PASS_COUNT=0
FAIL_COUNT=0

export LC_ALL=C.UTF-8

function Setup()
{
	rm -rf "${TEST_DIR}"
	mkdir -p "${TEST_DIR}/backup/ct101" "${TEST_DIR}/backup/ct102" "${TEST_DIR}/backup/share" \
		"${TEST_DIR}/backup/unmounted" "${TEST_DIR}/archive/ct102" \
		"${LXC_PATH}/ct101" "${LXC_PATH}/ct102" "${LXC_PATH}/ct103/conf.d" "${TEST_DIR}/backup/ct103"
	local FILE
	for FILE in backup/ct101/a.vbk backup/ct102/a.vbk backup/share/s.dat backup/unmounted/u.dat archive/ct102/x.dat backup/ct103/c.vbk
	do
		echo data > "${TEST_DIR}/${FILE}"
	done

	cat > "${LXC_PATH}/ct101/config" <<-EOF
		lxc.uts.name = ct101
		lxc.mount.entry = ${TEST_DIR}/backup/ct101 mnt/repo none bind,create=dir,idmap=container,nosuid,nodev 0 0
		lxc.mount.entry = ${TEST_DIR}/backup/share mnt/share none bind,ro 0 0
	EOF
	cat > "${LXC_PATH}/ct102/config" <<-EOF
		lxc.mount.entry = ${TEST_DIR}/backup/ct102 mnt/repo none bind 0 0
		lxc.mount.entry = ${TEST_DIR}/archive/ct102 mnt/archive none bind 0 0
	EOF
	cat > "${LXC_PATH}/ct103/config" <<-EOF
		lxc.include = ${LXC_PATH}/ct103/conf.d
	EOF
	cat > "${LXC_PATH}/ct103/conf.d/mounts.conf" <<-EOF
		lxc.mount.entry = ${TEST_DIR}/backup/ct103 mnt/repo none rbind 0 0
	EOF
	WriteConfig ""
}

function WriteConfig()
{
	local EXTRA="${1}"
	printf 'mount_root = %s\n%b' "${TEST_DIR}/backup" "${EXTRA}" > "${CONFIG_PATH}"
}

function StartBroker()
{
	local TARGET_DIR="${1}"
	"${PROJECT_DIR}/${TARGET_DIR}/release/lxc-immutable-broker" --socket "${SOCKET_PATH}" --config "${CONFIG_PATH}" > "${BROKER_LOG}" 2>&1 &
	BROKER_PID="${!}"
	sleep 0.5
}

function StopBroker()
{
	kill "${BROKER_PID}"
	wait "${BROKER_PID}" 2>/dev/null
}

# RunCase TARGET_DIR EXPECT CONTAINER FILE CHANGE [MODE]
#   EXPECT: reached (apply step reached), denied, quiet (left to kernel silently)
function RunCase()
{
	local TARGET_DIR="${1}"
	local EXPECT="${2}"
	local CONTAINER="${3}"
	local FILE="${4}"
	local CHANGE="${5}"
	local MODE="${6:-setflags}"
	local LINES_BEFORE
	local NEW_LINES
	local RESULT="FAIL"

	LINES_BEFORE="$(wc -l < "${BROKER_LOG}")"
	"${PROJECT_DIR}/${TARGET_DIR}/release/examples/fake_monitor" "${SOCKET_PATH}" "${LXC_PATH}" "${CONTAINER}" "${TEST_DIR}/${FILE}" "${CHANGE}" "${MODE}" > /dev/null 2>&1
	sleep 0.1
	NEW_LINES="$(tail -n "+$((LINES_BEFORE + 1))" "${BROKER_LOG}" | grep -v " connected ")"

	case "${EXPECT}" in
		reached)
			grep -qE " (APPLIED|FAILED) " <<< "${NEW_LINES}" && RESULT="PASS"
			;;
		denied)
			grep -q " DENIED " <<< "${NEW_LINES}" && RESULT="PASS"
			;;
		quiet)
			[[ -z "${NEW_LINES}" ]] && RESULT="PASS"
			;;
	esac

	if [[ "${RESULT}" == "PASS" ]]
	then
		PASS_COUNT=$((PASS_COUNT + 1))
	else
		FAIL_COUNT=$((FAIL_COUNT + 1))
	fi
	printf '%s  %-8s %-6s %-30s %s %s\n' "${RESULT}" "${EXPECT}" "${CONTAINER}" "${FILE}" "${CHANGE}" "${MODE}"
	if [[ "${RESULT}" == "FAIL" || -n "${VERBOSE:-}" ]]
	then
		sed 's/^/        /' <<< "${NEW_LINES}"
	fi
}

Setup

echo "##### Decision tests (insecure-test build)"
StartBroker target-test
RunCase target-test quiet   ct101 backup/ct101/a.vbk +A
RunCase target-test quiet   ct101 backup/ct101/a.vbk -A fsxattr
RunCase target-test reached ct101 backup/ct101/a.vbk +i
RunCase target-test reached ct101 backup/ct101/a.vbk +a fsxattr
RunCase target-test reached ct101 backup/ct101/a.vbk +i thread    # not the main thread
RunCase target-test reached ct101 backup/ct101/a.vbk +i unshared  # thread with its own fd table
RunCase target-test denied  ct101 backup/ct102/a.vbk +i thread
RunCase target-test denied  ct101 backup/ct102/a.vbk +i          # another container's directory
RunCase target-test denied  ct101 backup/unmounted/u.dat +i      # under mount_root, not mounted
RunCase target-test denied  ct101 backup/share/s.dat +i          # read-only bind mount
RunCase target-test reached ct102 backup/ct102/a.vbk +i
RunCase target-test denied  ct102 archive/ct102/x.dat +i         # mounted, outside mount_root
WriteConfig "[ct102]\nallow = ${TEST_DIR}/archive\n"
RunCase target-test reached ct102 archive/ct102/x.dat +i         # per-container allow
RunCase target-test denied  ct101 archive/ct102/x.dat +i         # allow is per container
WriteConfig ""
RunCase target-test reached ct103 backup/ct103/c.vbk +i          # mount from lxc.include directory
RunCase target-test denied  ct999 backup/ct101/a.vbk +i          # unknown container
StopBroker

echo "##### Real build (open_by_handle_at needs host privileges)"
StartBroker target
RunCase target quiet  ct101 backup/ct101/a.vbk +A
RunCase target denied ct101 backup/ct102/a.vbk +i
StopBroker

echo "##### Missing CAP_LINUX_IMMUTABLE"
StartBroker target-test
LINES_BEFORE="$(wc -l < "${BROKER_LOG}")"
setpriv --bounding-set -linux_immutable "${PROJECT_DIR}/target-test/release/examples/fake_monitor" "${SOCKET_PATH}" "${LXC_PATH}" ct101 "${TEST_DIR}/backup/ct101/a.vbk" +i > /dev/null 2>&1
sleep 0.1
if tail -n "+$((LINES_BEFORE + 1))" "${BROKER_LOG}" | grep -q "CAP_LINUX_IMMUTABLE"
then
	PASS_COUNT=$((PASS_COUNT + 1))
	echo "PASS  denied   ct101  (no CAP_LINUX_IMMUTABLE)"
else
	FAIL_COUNT=$((FAIL_COUNT + 1))
	echo "FAIL  denied   ct101  (no CAP_LINUX_IMMUTABLE)"
fi
StopBroker

echo "##### Turkish output sample"
LC_ALL=tr_TR.UTF-8 "${PROJECT_DIR}/target/release/lxc-immutable-broker" --help | head -n 1

echo
echo "PASS=${PASS_COUNT} FAIL=${FAIL_COUNT}"
[[ "${FAIL_COUNT}" -eq 0 ]]
