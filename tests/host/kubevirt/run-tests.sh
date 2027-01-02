#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
#
# run-tests.sh <command> [args] : platform tests for a Windows VM on KubeVirt (SUSE Virtualization / Harvester or
# any KubeVirt cluster), driven from a workstation with kubectl and virtctl.
#
#   setup [setup args]        copy tests/guest to C:\vmdp-tests and run Setup-Guest.ps1
#   driver <file.sys> [svc]   install a test build of pvvxblk (or svc) and reboot into it
#   functional [tests]        Run-GuestTests.ps1 (all functional tests or a comma list)
#   power-loss [runs]         load + durable writer, SIGKILL the VM's QEMU process after 60-120 s, verify  [3]
#   reset [runs]              load + durable writer, virsh reset after 60-120 s, verify                    [2]
#   pause [rounds]            load + durable writer, virtctl pause 30 s / unpause, verify                  [3]
#   migrate [count]           load + durable writer, live-migrate <count> times back and forth, verify      [10]
#   freeze [rounds]           load + durable writer, freeze through the guest agent (VSS) for 4 s, measure
#                             host-side write requests to the 'trim' disk while frozen, thaw, verify       [5]
#
# Environment: KUBECONFIG, NS [vmdp-tests], VM [vmdp-test], GUEST_KEY [~/.ssh/id_rsa], GUEST_USER [Administrator].
# The VM comes from gen-vm.py (disks with serials 'data' and 'trim', runStrategy Always).
set -u
cd "$(dirname "$0")"
NS=${NS:-vmdp-tests}; VM=${VM:-vmdp-test}; GUEST_KEY=${GUEST_KEY:-$HOME/.ssh/id_rsa}
GUEST_DIR='C:\vmdp-tests'
# SSH goes through 'virtctl port-forward --stdio' (one tunnel per connection, follows the VMI across migrations).
O=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=20 -o ServerAliveInterval=20
   -o "ProxyCommand=virtctl -n $NS port-forward --stdio=true vmi/$VM 22" -i "$GUEST_KEY")
GUEST=${GUEST_USER:-Administrator}@vmi-$VM
LOG=${LOG:-./results-$VM-$(date +%Y%m%d-%H%M%S).log}
k() { kubectl -n "$NS" "$@"; }

pod() {   # the running virt-launcher pod on the VMI's current node
    local node; node=$(k get vmi "$VM" -o jsonpath='{.status.nodeName}' 2>/dev/null)
    k get pod -l "vm.kubevirt.io/name=$VM" --field-selector="status.phase=Running${node:+,spec.nodeName=$node}" -o name | head -1
}
g() { ssh "${O[@]}" "$GUEST" "$@" | tr -d '\r'; }
gps() { local s=$1; shift; g "powershell -NoProfile -ExecutionPolicy Bypass -File $GUEST_DIR\\$s $*"; }
up() { for _ in $(seq 60); do g 'echo up' 2>/dev/null | grep -q up && return 0; sleep 10; done; echo "RESULT guest-up FAIL guest did not come back"; return 1; }
compute() { k exec "$(pod)" -c compute -- sh -c "$1"; }
wr_trim() {   # host-side write requests to the 'trim' disk
    # the compute container has no awk: grep and sed only
    compute 'd=$(virsh domblklist 1 | grep /trim | sed "s/^[[:space:]]*//; s/[[:space:]].*//"); virsh domblkstat 1 $d | grep " wr_req " | sed "s/.* //"'
}

start_load() {   # start the background load; FAIL now if the durable writer did not start
    local out; out=$(gps Start-Load.ps1 -Seconds "$1" 2>&1); echo "$out"
    echo "$out" | grep -q '^started:.*manifest lines: [1-9]' && return 0
    echo "RESULT load-start FAIL Start-Load.ps1 did not start the durable writer"; return 1
}

disrupt() {   # disrupt <name> <runs> <action>
    local i t0
    for i in $(seq "$2"); do
        echo "== $1 $i/$2"
        t0=$(g '(Get-Date).ToString("o")')
        start_load 900 || return
        sleep $((60 + RANDOM % 60))
        $3 || return
        up || return
        sleep 20
        gps Test-Durability.ps1 "-Since '$t0'"
    done
}
do_kill() {   # SIGKILL QEMU inside the compute container = power loss; runStrategy Always starts the VM again
    # The process is qemu-kvm or qemu-system-x86_64 (comm shows the first 15 characters: qemu-system-x86).
    local out
    out=$(compute 'for p in /proc/[0-9]*; do case "$(cat $p/comm 2>/dev/null)" in qemu-kvm|qemu-system-*) echo "SIGKILL qemu ${p#/proc/}"; kill -9 ${p#/proc/};; esac; done')
    echo "$out"
    if ! echo "$out" | grep -q SIGKILL; then echo "RESULT power-loss/kill FAIL no QEMU process found in the compute container"; return 1; fi
    sleep 30; k get vmi "$VM" -o jsonpath='{.status.phase}{"\n"}' 2>/dev/null | sed 's/^/vmi: /'; sleep 60
}
do_reset() { compute 'virsh reset 1' | tail -1; sleep 60; }

cmd=${1:-}; shift || true
{
echo "### $(date -u +%FT%TZ) run-tests.sh $cmd $* (vm $NS/$VM)"
case $cmd in
setup)
    up || exit 1
    g "New-Item -ItemType Directory -Force $GUEST_DIR | Out-Null"
    scp "${O[@]}" ../../guest/*.ps1 ../../guest/*.psm1 "$GUEST:C:/vmdp-tests/" >/dev/null
    gps Setup-Guest.ps1 "$@" ;;
driver)
    scp "${O[@]}" "$1" "$GUEST:C:/vmdp-tests/test-driver.sys" >/dev/null
    gps Install-TestDriver.ps1 -Sys "$GUEST_DIR\\test-driver.sys" -Service "${2:-pvvxblk}"
    g 'Restart-Computer -Force' || true; sleep 60; up && g "Import-Module $GUEST_DIR\\VmdpTest.psm1; Get-PvDriverInfo" ;;
functional) gps Run-GuestTests.ps1 ${1:+-Tests $1} ;;
power-loss) disrupt power-loss "${1:-3}" do_kill ;;
reset) disrupt reset "${1:-2}" do_reset ;;
pause)
    t0=$(g '(Get-Date).ToString("o")'); start_load 400 || exit 1; sleep 30
    for _ in $(seq "${1:-3}"); do virtctl -n "$NS" pause vm "$VM"; sleep 30; virtctl -n "$NS" unpause vm "$VM"; sleep 30; done
    gps Test-Durability.ps1 "-Since '$t0'" ;;
migrate)
    t0=$(g '(Get-Date).ToString("o")'); start_load 3600 || exit 1; sleep 30
    for i in $(seq "${1:-10}"); do
        name=vmdp-mig-$(date +%s)
        k create -f - >/dev/null <<EOF
apiVersion: kubevirt.io/v1
kind: VirtualMachineInstanceMigration
metadata: {name: $name}
spec: {vmiName: $VM}
EOF
        for _ in $(seq 180); do ph=$(k get vmim "$name" -o jsonpath='{.status.phase}'); [[ $ph == Succeeded || $ph == Failed ]] && break; sleep 5; done
        ms=$(k get vmi "$VM" -o jsonpath='{.status.migrationState.sourceNode} -> {.status.migrationState.targetNode}, {.status.migrationState.startTimestamp} .. {.status.migrationState.endTimestamp}')
        [ "$ph" = Succeeded ] && st=PASS || st=FAIL
        echo "RESULT migrate/$i $st $ms"
        sleep 20
    done
    gps Test-Durability.ps1 "-Since '$t0'" ;;
freeze)
    api=/apis/subresources.kubevirt.io/v1/namespaces/$NS/virtualmachineinstances/$VM
    g 'Start-Service QEMU-GA -ErrorAction SilentlyContinue'
    t0=$(g '(Get-Date).ToString("o")'); start_load 600 || exit 1; sleep 30
    for r in $(seq "${1:-5}"); do
        echo '{"unfreezeTimeout":"1m"}' | kubectl replace --raw "$api/freeze" -f - >/dev/null && fz=ok || fz=failed
        w1=$(wr_trim); sleep 4; w2=$(wr_trim)
        echo '{}' | kubectl replace --raw "$api/unfreeze" -f - >/dev/null && th=ok || th=failed
        sleep 4; w3=$(wr_trim)
        [ "$fz" = ok ] && [ "$th" = ok ] && [ $((w2 - w1)) -eq 0 ] && [ $((w3 - w2)) -gt 0 ] && st=PASS || st=FAIL
        echo "RESULT freeze/$r $st freeze $fz, thaw $th; write requests to the NTFS 'trim' disk: +$((w2 - w1)) in 4 s frozen, +$((w3 - w2)) in 4 s after thaw"
    done
    gps Test-Durability.ps1 "-Since '$t0'"
    g 'vssadmin list writers | Select-String "Last error" | Group-Object Line | ForEach-Object { "VSS writers: $($_.Count)x $($_.Name.Trim())" }' ;;
*) sed -n 3,21p "$0" ;;
esac
} 2>&1 | tee -a "$LOG"
echo "log: $LOG"
exit "$(grep -c '^RESULT .* FAIL' "$LOG")"
