# VMDP driver tests

Tests for the VMDP Windows drivers, run in a Windows guest and driven from the host. Today they cover the
virtio-blk driver (pvvxblk) in depth and the virtio-scsi driver (pvvxscsi) as the boot disk. Other drivers
(network, balloon, serial, RNG, fs, pvpanic, fwcfg) and Xen hosts are planned (see "Not covered yet").

The same guest scripts run on two kinds of host:

- **QEMU/KVM host** (`host/qemu`): a Linux host runs the guest under plain QEMU. This host can inject faults
  (failing writes, tiny virtqueues, single-vector MSI-X, power loss) and can read the device's state from
  QEMU, so the driver bugs show up here.
- **KubeVirt cluster** (`host/kubevirt`): SUSE Virtualization (Harvester) or any KubeVirt cluster. Use this
  for what only a cluster has: live migration, guest-agent freeze (VSS), and the production disk layout.

Every check prints one line, `RESULT <name> PASS|FAIL|SKIP <detail>`. Each runner exits with the number of
FAIL lines and appends everything to a log file.

## Layout

```
tests/
  guest/                    PowerShell, copied into the guest as C:\vmdp-tests
    VmdpTest.psm1           shared helpers (disk lookup by serial, raw I/O, event log, DiskSpd)
    Setup-Guest.ps1         one-time guest preparation
    Install-TestDriver.ps1  swap a test build of a driver in (and -Restore the original)
    Run-GuestTests.ps1      runs the functional tests below and prints a summary
    Test-*.ps1              one functional test each
    Start-Load.ps1          background load for the disruptive tests (durable writer + DiskSpd)
    Durable-Writer.ps1      writes, acknowledges and records 1 MiB slots on T:
    Test-Durability.ps1     after a disruption: durability, chkdsk, event log, bugcheck
    Get-DiskSize.ps1        disk size as Windows sees it (resize test)
  host/qemu/
    run-guest.sh            start/stop the test guest with the standard test disks
    qmp.py                  QMP helper: device health, queue state, resize, reset, pause, kill
    run-tests.sh            runs the tests from the host
  host/kubevirt/
    gen-vm.py               generates the test VM (PVCs, cloud-init, VirtualMachine)
    migration-policy.yaml   auto-converge policy so migrations under load finish
    run-tests.sh            runs the tests from a workstation with kubectl/virtctl
```

## What is tested

The functional tests run on both kinds of host. Some need a disk only the QEMU host provides; without that
disk they SKIP.

- **scsi** (`Test-ScsiCommands.ps1`): the SCSI commands the driver emulates, sent with
  IOCTL_SCSI_PASS_THROUGH to every pvvxblk disk:
  - VPD page 80 returns the virtio serial;
  - page 83 is unique per disk, also for disks without a serial;
  - an INQUIRY VPD with an 8-byte allocation never writes more than 8 bytes;
  - READ CAPACITY(16) gives the physical-sector exponent and zeroed reserved bytes;
  - the Logical Block Provisioning page (B2) is consistent with discard support;
  - GET LBA STATUS is rejected, not answered with stale data.
- **wce** (`Test-WriteCache.ps1`): the write-cache setting (VIRTIO_BLK_F_CONFIG_WCE) can be turned off and on
  through Windows and reads back.
- **trim** (`Test-Trim.ps1`): Optimize-Volume -ReTrim completes (discard/UNMAP).
- **fua** (`Test-FuaError.ps1`): a write the host fails must fail in Windows, also a write-through (FUA) write,
  which the driver emulates as write + flush. Needs the `errdisk` disk (QEMU host).
- **queuefull** (`Test-QueueFull.ps1`): fills a virtqueue while SYNCHRONIZE CACHE and UNMAP run on the same disk.
  No request may fail and the device must stay healthy. It is only meaningful with a small queue
  (QEMU `queue-size=16`); StorPort's per-LUN limit keeps 256-entry queues from filling.
- **integrity** (`Test-Integrity.ps1`): parallel 1 GiB copies on NTFS under DiskSpd load; SHA-256 must match.
- **busreset** (`Test-BusReset.ps1`): IOCTL_STORAGE_RESET_BUS every 3 s under load; no I/O error, no hang.

The QEMU host adds two checks after the tests:

- **device health** (`qmp.py health`): QEMU did not mark any device broken (VIRTIO_CONFIG_S_NEEDS_RESET), and
  QEMU's stderr is empty. Misuse such as overfilling a ring ("Virtqueue size exceeded") shows up here even
  when Windows reports no error.
- **resize** (`run-tests.sh resize`):
  - grows the single-vector disk `resz`; the config interrupt must reach the driver (the ISR bit is cleared)
    and Windows must see the new size;
  - grows `data` three times under load.

The disruptive tests run `Start-Load.ps1` (durable writer on T:, DiskSpd on the raw disks), disrupt the VM,
then run `Test-Durability.ps1`. That script checks four things:

- every write that Windows acknowledged as durable reads back intact;
- chkdsk is clean;
- the event log has no storage warnings or errors;
- there was no bugcheck.

The disruptions:

- **power loss**: QEMU host: `qmp.py kill` (SIGKILL QEMU). KubeVirt: SIGKILL the qemu-kvm process in the
  virt-launcher pod.
- **reset**: QEMU host: QMP system_reset. KubeVirt: virsh reset.
- **pause**: the VM is paused for 30 s, then resumed (QEMU and KubeVirt).
- **migrate**: KubeVirt only. Live-migrate back and forth under load.
- **freeze**: KubeVirt only. Freeze through the guest agent (VSS). The host must see zero writes to the
  NTFS disk while frozen, and writes resuming after the thaw.

## Guest requirements

- **Windows:** Windows Server 2016 or later, or Windows 10/11, x64, with PowerShell 5.1. Validated on
  Windows Server 2025.
- **VMDP installed** (pvvxblk and pvvxscsi). The **boot disk must not be on pvvxblk**: put it on virtio-scsi
  (pvvxscsi) or SATA, so a broken pvvxblk test build cannot make the guest unbootable. Both runners do this
  by default.
- **OpenSSH Server**, with the host runner's public key authorized for Administrator and **PowerShell as the
  SSH default shell** (the runners send PowerShell commands). `Setup-Guest.ps1 -SshKey <file.pub>` sets up
  both. On KubeVirt, gen-vm.py's
  cloud-init does it if the image has cloudbase-init.
- **Test-signed drivers:** `Setup-Guest.ps1 -TestSigning` turns on testsigning (Secure Boot must be off), and
  `-Cert <file.cer>` trusts the signing certificate. Signed release builds need neither.
- **Driver Verifier** (recommended): `Setup-Guest.ps1 -Verifier` enables standard flags for pvvxblk and
  pvvxscsi. The bugcheck checks then catch driver faults Verifier finds.
- **DiskSpd:** Setup-Guest.ps1 downloads it from GitHub into `C:\vmdp-tests\bin`. Without internet access,
  copy `diskspd.exe` (amd64) there by hand.
- **QEMU guest agent** (KubeVirt freeze test only): the VMDP installer or virtio-win's qemu-ga, service
  `QEMU-GA`.
- **Resources:** 4 or more vCPUs (8 on QEMU, so 8 queues are exercised) and 8 GiB of memory.

The tests find their disks by **virtio serial number**: `data`, `trim`, `errdisk`, `resz`. The disks
without a serial are found by sector size. Tests that wipe disks only touch disks with these serials, or the
serial-less 4Kn disk, all of which the runners create. Never point them at a disk that holds data.

## QEMU/KVM host

### Requirements

- **Host:** Linux x86_64 with KVM (`/dev/kvm`). A nested KVM host (a VM with nested virtualization) works.
  Validated on SUSE Linux Enterprise Server 16.1 with QEMU 11.0.5, nested on SUSE Virtualization.
- **QEMU 8.2 or later:** the runner uses the `x-query-virtio-status` and `x-query-virtio-queue-status` QMP
  commands, the `blkdebug` block driver, `queue-size=` and `vectors=` on virtio-blk-pci, and `-blockdev` JSON.
- **Packages:** `qemu-x86` (or your distribution's qemu-system-x86_64), `qemu-img`, `python3` (standard library
  only), `socat`, `openssh` client.
- **Run as root**, or as a user who can open /dev/kvm and write WORK.
- **Disk space:** about 16 GiB free in WORK (`/var/lib/vmdp-tests`) for the sparse test disks and the boot
  overlay, which grows with guest writes.
- **Memory:** the guest's MEM (16 GiB by default; set `MEM=8G` on a small host) plus about 1 GiB.
- **UEFI guests:** OVMF (`qemu-ovmf-x86_64`); set `FIRMWARE=uefi OVMF_CODE=... OVMF_VARS=...`.
- **A boot image** (qcow2 or raw) with Windows + VMDP and the guest requirements above. The runner boots
  it through a qcow2 overlay, so the image is never modified (`OVERLAY=0` to boot it directly).
- **An SSH key pair** for root on this host; its public key goes into the guest (`GUEST_KEY` = private key).

### Running

```bash
cd tests/host/qemu
export GUEST_KEY=/root/.ssh/id_ed25519
BOOT=/var/lib/images/win2025-vmdp.qcow2 ./run-guest.sh start   # guest SSH on 127.0.0.1:2201
./run-tests.sh setup -Verifier -TestSigning       # once per guest (first time: run Setup-Guest.ps1 -SshKey
                                                  # by hand in the guest, or use an image that has sshd)
./run-tests.sh driver /path/to/pvvxblk.sys        # optional: test build; reboots the guest into it
./run-tests.sh functional                         # ~15 min
./run-tests.sh resize                             # ~8 min
./run-tests.sh pause                              # ~10 min
./run-tests.sh reset                              # ~10 min per run
./run-tests.sh power-loss                         # ~10 min per run
./run-tests.sh all                                # all of the above in order
./run-guest.sh stop
```

Logs are written to `WORK/results-<timestamp>.log`. `python3 qmp.py queues trim` shows the virtqueue indexes
while a test runs. When a test build breaks a device badly enough that the guest hangs at shutdown,
`python3 qmp.py reset` recovers it.

To put the original driver back: `ssh ... powershell -File C:\vmdp-tests\Install-TestDriver.ps1 -Restore
-Service pvvxblk`, then reboot.

## KubeVirt cluster

### Requirements

- **Cluster:** SUSE Virtualization (Harvester) or another KubeVirt cluster. Validated on SUSE
  Virtualization v1.10.0-rc4 (KubeVirt 1.9.1): functional, pause, power-loss, freeze. The `migrate`
  command has not been run through this runner yet (the same migration loop was run by hand on a
  3-node cluster).
- **Workstation:** `kubectl` and `virtctl` matching the cluster, `python3`, `ssh`/`scp`, and
  `KUBECONFIG` set explicitly to the cluster. Permissions: create PVCs, DataVolumes, VMs and VMI
  migrations in the namespace, port-forward to VMIs (SSH), exec into virt-launcher pods (power-loss, reset and freeze read or signal
  QEMU there), and use the KubeVirt subresource API (pause, freeze).
- **Boot image:** a PVC with Windows + VMDP. gen-vm.py clones it, so the source stays untouched.
- **Storage:** a block-mode StorageClass for the test disks.
  - **Live migration:** ReadWriteMany block volumes (`--rwx`; on SUSE Virtualization the default Longhorn
    class works), at least two schedulable nodes, and `migration-policy.yaml` applied
    (`kubectl apply -f migration-policy.yaml`). Under heavy writes, migration only converges with
    auto-converge.
  - **trim:** the class must pass discard through. Longhorn does; otherwise trim SKIPs.
- **Fault-injection tests:** queuefull (meaningful only with small queues), fua (needs a disk that fails
  writes) and resize run on the QEMU host. On a cluster, queuefull still runs as a stress test and fua
  SKIPs.

### Running

```bash
cd tests/host/kubevirt
export KUBECONFIG=/path/to/cluster.yaml NS=vmdp-tests VM=vmdp-test GUEST_KEY=~/.ssh/id_rsa
kubectl create namespace $NS
./gen-vm.py --name $VM --namespace $NS --boot-pvc win2025-vmdp --boot-pvc-namespace images \
            --storage-class harvester-longhorn --rwx --ssh-key ~/.ssh/id_rsa.pub | kubectl apply -f -
kubectl apply -f migration-policy.yaml       # label selector vmdp-tests/vm=vmdp-test; edit for another VM name
./run-tests.sh setup -Verifier -TestSigning  # SSH reaches the guest through virtctl port-forward --stdio
./run-tests.sh driver /path/to/pvvxblk.sys
./run-tests.sh functional scsi,wce,trim,integrity,busreset
./run-tests.sh power-loss 1
./run-tests.sh pause
./run-tests.sh freeze
./run-tests.sh migrate 10
```

The log is `./results-<vm>-<timestamp>.log`. Delete everything with `kubectl delete namespace $NS`.

## Pass criteria

- A run passes when there are no FAIL lines; the runner's exit code is 0.
- SKIP means the host did not provide what the test needs (a disk, a feature). It is not a failure, but a
  full run on the QEMU host should have no SKIP.
- Run a test build with Driver Verifier on. A bugcheck during a run is a FAIL even if the guest recovers.
- For a driver change, run the functional tests and at least one power loss on the QEMU host. For
  changes to queueing, interrupts or reset handling, also run a migration and a freeze on a cluster.

## Other hosts

- **Failing writes without QEMU** (for Test-FuaError): give the guest a device-mapper disk whose 4 KiB at
  100 MiB returns EIO, with the serial `errdisk`:
  ```bash
  # 1 GiB disk: sectors 0-204799 linear, 204800-204807 error, the rest linear
  dmsetup create errdisk <<EOF
  0 204800 linear /dev/<backing> 0
  204800 8 error
  204808 1892344 linear /dev/<backing> 204808
  EOF
  ```
- **Plain libvirt:** use the same disks as `run-guest.sh` (`<serial>`, `<driver queues= queue_size=>`, a
  `<blockio>` element for 512e/4Kn). Run the guest scripts over SSH: `Run-GuestTests.ps1` and
  `Start-Load.ps1` / `Test-Durability.ps1` around your own disruption.

## Not covered yet

- **Xen hosts:** the Xen PV drivers (pvvx on Xen) and a Xen host runner.
- **Other drivers:** network (virtio-net/pvvxnet), balloon, serial, RNG, virtiofs, pvpanic, fwcfg.
- **Installer:** install, upgrade and uninstall of the VMDP package.
- **AutoHCK:** HLK playlists for the drivers.
