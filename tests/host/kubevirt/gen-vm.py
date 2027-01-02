#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright 2026 SUSE LLC
"""gen-vm.py : print a KubeVirt Windows test VM (cloud-init Secret, PVCs, VirtualMachine) as a JSON List.

  gen-vm.py --name vmdp-test --namespace vmdp-tests --boot-pvc <pvc with Windows + VMDP> \\
            --storage-class <block SC for the test disks> [--rwx] [--queues 4] [--ssh-key ~/.ssh/id_rsa.pub]

- Boot disk: a clone (DataVolume) of --boot-pvc on the SCSI bus (pvvxscsi), so replacing pvvxblk never touches
  the boot path.  --boot-image-sc puts the clone on another storage class.
- Test disks on virtio-blk (pvvxblk) with the serials the guest tests look for: data (8 GiB), trim (4 GiB, NTFS T:).
  blockMultiQueue gives each disk one queue per vCPU; ioThreadsPolicy=auto adds IOThreads.
- --rwx: ReadWriteMany block volumes, needed for live migration.
- Cloud-init (NoCloud, SATA): installs OpenSSH Server, authorizes --ssh-key for Administrator, onlines disks.
  The image needs cloudbase-init (or another NoCloud agent); otherwise set up SSH by hand (Setup-Guest.ps1 -SshKey).
- The label vmdp-tests/vm=<name> selects the VM in migration-policy.yaml.
Apply with: gen-vm.py ... | kubectl apply -f -
"""
import argparse, json, os

a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
a.add_argument('--name', default='vmdp-test')
a.add_argument('--namespace', default='vmdp-tests')
a.add_argument('--boot-pvc', required=True, help='PVC (in --boot-pvc-namespace) holding the Windows boot disk')
a.add_argument('--boot-pvc-namespace', default=None)
a.add_argument('--boot-size', default='64Gi')
a.add_argument('--boot-image-sc', default=None, help='storage class of the boot clone [--storage-class]')
a.add_argument('--storage-class', required=True)
a.add_argument('--rwx', action='store_true', help='ReadWriteMany volumes (live migration)')
a.add_argument('--cpus', type=int, default=4)
a.add_argument('--memory', default='8Gi')
a.add_argument('--ssh-key', default='~/.ssh/id_rsa.pub')
o = a.parse_args()

ns, vm = o.namespace, o.name
mode = ['ReadWriteMany'] if o.rwx else ['ReadWriteOnce']
pub = open(os.path.expanduser(o.ssh_key)).read().strip()
ud = f"""#cloud-config
write_files:
- path: C:\\vmdp-tests\\key.pub
  content: |
    {pub}
runcmd:
- powershell -NoProfile -Command "Get-Disk | Where-Object IsOffline | Set-Disk -IsOffline $false; Get-Disk | Where-Object IsReadOnly | Set-Disk -IsReadOnly $false"
- powershell -NoProfile -Command "Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0; New-Item -ItemType Directory -Force C:\\ProgramData\\ssh | Out-Null; Copy-Item C:\\vmdp-tests\\key.pub C:\\ProgramData\\ssh\\administrators_authorized_keys -Force; icacls C:\\ProgramData\\ssh\\administrators_authorized_keys /inheritance:r /grant 'Administrators:F' /grant 'SYSTEM:F'; New-ItemProperty -Path HKLM:\\SOFTWARE\\OpenSSH -Name DefaultShell -Value 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' -PropertyType String -Force; Set-Service sshd -StartupType Automatic; Start-Service sshd; New-NetFirewallRule -Name vmdp-tests-sshd -DisplayName sshd -Protocol TCP -LocalPort 22 -Action Allow -ErrorAction SilentlyContinue"
"""


def pvc(name, size):
    return {'apiVersion': 'v1', 'kind': 'PersistentVolumeClaim', 'metadata': {'name': name, 'namespace': ns},
            'spec': {'accessModes': mode, 'volumeMode': 'Block', 'storageClassName': o.storage_class,
                     'resources': {'requests': {'storage': size}}}}


items = [
    {'apiVersion': 'v1', 'kind': 'Secret', 'metadata': {'name': f'{vm}-ci', 'namespace': ns}, 'stringData': {'userdata': ud}},
    {'apiVersion': 'cdi.kubevirt.io/v1beta1', 'kind': 'DataVolume', 'metadata': {'name': f'{vm}-boot', 'namespace': ns},
     'spec': {'source': {'pvc': {'namespace': o.boot_pvc_namespace or ns, 'name': o.boot_pvc}},
              'storage': {'storageClassName': o.boot_image_sc or o.storage_class, 'volumeMode': 'Block',
                          'accessModes': mode, 'resources': {'requests': {'storage': o.boot_size}}}}},
    pvc(f'{vm}-data', '8Gi'),
    pvc(f'{vm}-trim', '4Gi'),
]
disks = [{'name': 'boot', 'bootOrder': 1, 'disk': {'bus': 'scsi'}},
         {'name': 'data', 'serial': 'data', 'disk': {'bus': 'virtio'}, 'dedicatedIOThread': True},
         {'name': 'trim', 'serial': 'trim', 'disk': {'bus': 'virtio'}},
         {'name': 'cloudinitdisk', 'disk': {'bus': 'sata'}}]
vols = [{'name': 'boot', 'dataVolume': {'name': f'{vm}-boot'}},
        {'name': 'data', 'persistentVolumeClaim': {'claimName': f'{vm}-data'}},
        {'name': 'trim', 'persistentVolumeClaim': {'claimName': f'{vm}-trim'}},
        {'name': 'cloudinitdisk', 'cloudInitNoCloud': {'secretRef': {'name': f'{vm}-ci'}}}]
hv = {k: {'enabled': True} for k in ('relaxed', 'vapic', 'vpindex', 'synic', 'ipi', 'runtime', 'reset')}
hv['spinlocks'] = {'enabled': True, 'spinlocks': 8191}
hv['synictimer'] = {'enabled': True, 'direct': {'enabled': True}}
domain = {'cpu': {'cores': o.cpus, 'sockets': 1, 'threads': 1},
          'memory': {'guest': o.memory},
          'resources': {'requests': {'memory': o.memory}},
          'ioThreadsPolicy': 'auto',
          'devices': {'disks': disks, 'blockMultiQueue': True,
                      'interfaces': [{'name': 'default', 'model': 'virtio', 'masquerade': {}}]},
          'features': {'acpi': {'enabled': True}, 'apic': {'enabled': True}, 'smm': {'enabled': True}, 'hyperv': hv},
          'clock': {'utc': {}, 'timer': {'hpet': {'present': False}, 'hyperv': {'present': True},
                                         'pit': {'tickPolicy': 'delay'}, 'rtc': {'tickPolicy': 'catchup'}}}}
items.append({'apiVersion': 'kubevirt.io/v1', 'kind': 'VirtualMachine', 'metadata': {'name': vm, 'namespace': ns},
              'spec': {'runStrategy': 'Always', 'template': {
                  'metadata': {'labels': {'vmdp-tests/vm': vm}},
                  'spec': {'hostname': vm, 'evictionStrategy': 'LiveMigrate' if o.rwx else 'None',
                           'terminationGracePeriodSeconds': 60, 'domain': domain,
                           'networks': [{'name': 'default', 'pod': {}}], 'volumes': vols}}}})
print(json.dumps({'apiVersion': 'v1', 'kind': 'List', 'items': items}, indent=1))
