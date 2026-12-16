#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# run-tests.sh <command> [args] : drive the guest tests from the QEMU host (run as root, next to run-guest.sh).
#
#   setup [setup args]        copy tests/guest to C:\vmdp-tests in the guest and run Setup-Guest.ps1 there
#   driver <file.sys> [svc]   install a test build of pvvxblk (or svc) in the guest and reboot into it
#   functional [tests]        Run-GuestTests.ps1 (all functional tests, or a comma list), then device health
#   power-loss [runs]         load + durable writer, SIGKILL QEMU after 60-120 s, restart, verify   [3 runs]
#   reset [runs]              load + durable writer, system_reset after 60-120 s, verify          [2 runs]
#   pause [rounds]            load + durable writer, pause the VM 30 s / resume, verify           [3 rounds]
#   resize                    grow the single-vector 'resz' disk while idle (config interrupt must arrive), then
#                             grow 'data' 3 times under load (dedicated config vector); Windows must see each size
#   all                       functional, resize, pause, reset, power-loss
#
# Environment: WORK (as run-guest.sh), SSH_PORT [2201], GUEST_KEY [~/.ssh/id_rsa], GUEST_USER [Administrator].
# Every check prints "RESULT <name> PASS|FAIL|SKIP"; the exit code is the number of FAIL lines.
set -u
cd "$(dirname "$0")"
export WORK=${WORK:-/var/lib/vmdp-tests}
SSH_PORT=${SSH_PORT:-2201}; GUEST_KEY=${GUEST_KEY:-$HOME/.ssh/id_rsa}; GUEST_USER=${GUEST_USER:-Administrator}
GUEST_DIR='C:\vmdp-tests'
O=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 -o ServerAliveInterval=20 -i "$GUEST_KEY")
LOG=$WORK/results-$(date +%Y%m%d-%H%M%S).log

g() { ssh "${O[@]}" -p "$SSH_PORT" "$GUEST_USER@127.0.0.1" "$@" | tr -d '\r'; }
gps() { local s=$1; shift; g "powershell -NoProfile -ExecutionPolicy Bypass -File $GUEST_DIR\\$s $*"; }
up() { for _ in $(seq 60); do g 'echo up' 2>/dev/null | grep -q up && return 0; sleep 10; done; echo "RESULT guest-up FAIL guest did not come back"; return 1; }
health() {
    local devs="data trim e512 k4n errdisk resz" st=PASS
    python3 qmp.py health $devs || st=FAIL
    if grep -v '^$' "$WORK/qemu.err" | grep -q .; then echo "qemu stderr:"; sed 's/^/  /' "$WORK/qemu.err"; st=FAIL; fi
    echo "RESULT qemu-device-health $st"
}
restart_qemu() { sleep 3; ./run-guest.sh start >/dev/null; }

start_load() {   # start the background load; FAIL now if the durable writer did not start
    local out; out=$(gps Start-Load.ps1 -Seconds "$1" 2>&1); echo "$out"
    echo "$out" | grep -q '^started:.*manifest lines: [1-9]' && return 0
    echo "RESULT load-start FAIL Start-Load.ps1 did not start the durable writer"; return 1
}

disrupt() {   # disrupt <name> <runs> <action>
    local name=$1 runs=$2 action=$3 i t0
    for i in $(seq "$runs"); do
        echo "== $name $i/$runs"
        t0=$(g '(Get-Date).ToString("o")')
        start_load 900 || return
        sleep $((60 + RANDOM % 60))
        $action
        up || return
        sleep 20
        gps Test-Durability.ps1 "-Since '$t0'"
        health
    done
}
do_kill() { python3 qmp.py kill; restart_qemu; sleep 30; }
do_reset() { python3 qmp.py reset; sleep 60; }

cmd=${1:-}; shift || true
{
echo "### $(date -u +%FT%TZ) run-tests.sh $cmd $*"
case $cmd in
setup)
    up || exit 1
    g "if (Test-Path $GUEST_DIR) { Remove-Item -Recurse -Force $GUEST_DIR\\*.ps1,$GUEST_DIR\\*.psm1 }; New-Item -ItemType Directory -Force $GUEST_DIR | Out-Null"
    scp "${O[@]}" -P "$SSH_PORT" ../../guest/*.ps1 ../../guest/*.psm1 "$GUEST_USER@127.0.0.1:C:/vmdp-tests/" >/dev/null
    gps Setup-Guest.ps1 "$@" ;;
driver)
    scp "${O[@]}" -P "$SSH_PORT" "$1" "$GUEST_USER@127.0.0.1:C:/vmdp-tests/test-driver.sys" >/dev/null
    gps Install-TestDriver.ps1 -Sys "$GUEST_DIR\\test-driver.sys" -Service "${2:-pvvxblk}"
    g 'Restart-Computer -Force' || true; sleep 60; up && g "Import-Module $GUEST_DIR\\VmdpTest.psm1; Get-PvDriverInfo" ;;
functional)
    : > "$WORK/qemu.err"
    gps Run-GuestTests.ps1 ${1:+-Tests $1}; health ;;
power-loss) disrupt power-loss "${1:-3}" do_kill ;;
reset) disrupt reset "${1:-2}" do_reset ;;
pause)
    t0=$(g '(Get-Date).ToString("o")'); start_load 400 || exit 1; sleep 30
    for _ in $(seq "${1:-3}"); do python3 qmp.py pause; sleep 30; python3 qmp.py cont; sleep 30; done
    gps Test-Durability.ps1 "-Since '$t0'"; health ;;
resize)
    before=$(gps Get-DiskSize.ps1 -Serial resz)
    out=$(python3 qmp.py resize resz +268435456); echo "$out"
    echo "$out" | grep -q 'cleared by the driver' && st=PASS || st=FAIL
    echo "RESULT resize/single-vector-config-interrupt $st idle disk, one MSI-X vector"
    sleep 5; now=$(gps Get-DiskSize.ps1 -Serial resz); want=$(python3 qmp.py size resz)
    [ "$now" = "$want" ] && st=PASS || st=FAIL
    echo "RESULT resize/single-vector-size $st Windows $now, host $want (was $before)"
    t0=$(g '(Get-Date).ToString("o")'); start_load 300 || exit 1; sleep 30
    for _ in 1 2 3; do python3 qmp.py resize data +268435456 | head -1; sleep 10; done
    want=$(python3 qmp.py size data); now=$(gps Get-DiskSize.ps1 -Serial data)
    [ "$now" = "$want" ] && st=PASS || st=FAIL
    echo "RESULT resize/under-load-size $st Windows $now, host $want"
    gps Test-Durability.ps1 "-Since '$t0'"; health ;;
all)
    for c in functional resize pause reset power-loss; do "$0" "$c"; done ;;
*) sed -n 3,22p "$0" ;;
esac
} 2>&1 | tee -a "$LOG"
echo "log: $LOG"
exit "$(grep -c '^RESULT .* FAIL' "$LOG")"
