#!/bin/bash
# Aracıyı sahte LXC izleyicisi (examples/fake_monitor) ile uçtan uca sınar.
# Ayrıcalıksız bir kapsayıcı içinde çalışır; gerçek +i ancak ana makinede başarılı olur.
set -u

PROJE_DIZINI="$(cd "$(dirname "${0}")/.." && pwd)"
SINAMA_DIZINI="${SINAMA_DIZINI:-/root/ib-test}"
SOKET="${SINAMA_DIZINI}/s.sock"
ARACI_PID=""

function Hazirla()
{
	rm -rf "${SINAMA_DIZINI}"
	mkdir -p "${SINAMA_DIZINI}/repo" "${SINAMA_DIZINI}/disari" "${SINAMA_DIZINI}/conf"
	echo veri > "${SINAMA_DIZINI}/repo/yedek.vbk"
	echo veri > "${SINAMA_DIZINI}/disari/baska.dosya"
	echo "allow = ${SINAMA_DIZINI}/repo" > "${SINAMA_DIZINI}/conf/ct101.conf"
}

function AraciBaslat()
{
	local HEDEF_DIZINI="${1}"
	"${PROJE_DIZINI}/${HEDEF_DIZINI}/release/lxc-immutable-broker" --socket "${SOKET}" --config-dir "${SINAMA_DIZINI}/conf" > "${SINAMA_DIZINI}/araci.log" 2>&1 &
	ARACI_PID="${!}"
	sleep 0.5
}

function AraciDurdur()
{
	kill "${ARACI_PID}"
	wait "${ARACI_PID}" 2>/dev/null
	echo "--- aracı günlüğü"
	sed "s/^/    /" "${SINAMA_DIZINI}/araci.log"
}

function Sina()
{
	local HEDEF_DIZINI="${1}"
	local DOSYA="${3}"
	shift
	echo "=== ${*}"
	"${PROJE_DIZINI}/${HEDEF_DIZINI}/release/examples/fake_monitor" "${SOKET}" "${@}" 2>&1 | sed "s/^/    /"
	lsattr "${DOSYA}" 2>/dev/null | sed "s/^/    lsattr: /"
}

Hazirla

echo "##### GÜVENLİ DERLEME"
AraciBaslat target
for MOD in setflags fsxattr
do
	Sina target ct101 "${SINAMA_DIZINI}/repo/yedek.vbk" +A "${MOD}"
	Sina target ct101 "${SINAMA_DIZINI}/repo/yedek.vbk" -A "${MOD}"
	Sina target ct101 "${SINAMA_DIZINI}/repo/yedek.vbk" +i "${MOD}"
done
Sina target ct101 "${SINAMA_DIZINI}/disari/baska.dosya" +i
Sina target bilinmeyen "${SINAMA_DIZINI}/repo/yedek.vbk" +i
AraciDurdur

echo "##### SINAMA DERLEMESİ (insecure-test)"
AraciBaslat target-test
Sina target-test ct101 "${SINAMA_DIZINI}/repo/yedek.vbk" +i
Sina target-test ct101 "${SINAMA_DIZINI}/repo/yedek.vbk" +a fsxattr
Sina target-test ct101 "${SINAMA_DIZINI}/disari/baska.dosya" +i
echo "=== CAP_LINUX_IMMUTABLE olmadan"
setpriv --bounding-set -linux_immutable "${PROJE_DIZINI}/target-test/release/examples/fake_monitor" "${SOKET}" ct101 "${SINAMA_DIZINI}/repo/yedek.vbk" +i 2>&1 | sed "s/^/    /"
AraciDurdur
