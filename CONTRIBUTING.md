# Contributing to VMDP

Bug reports, test results and pull requests are welcome.

For a security problem, do not open an issue or a pull request. See [SECURITY.md](SECURITY.md).

## Reporting a bug

1. Check that the problem still exists with the [latest release](https://github.com/SUSE/vmdp/releases/latest).
2. Look for an existing [issue](https://github.com/SUSE/vmdp/issues).
3. Open a new issue with the bug report form.

This command, run in PowerShell in the VM, lists the installed SUSE drivers and their versions:

```powershell
Get-CimInstance Win32_PnPSignedDriver | Where-Object DeviceName -like 'SUSE*' | Format-Table DeviceName, DriverVersion, InfName
```

Issues are public. Remove host names, IP addresses and customer data from logs. Do not attach a memory dump: it can contain passwords and private data. Give the bug check code and its parameters instead.

## Where the code is

| Directory | Content |
|---|---|
| `virtio/` | virtio drivers, and the code shared by the storage and network drivers |
| `xen/` | Xen drivers |
| `pvvx/` | Combined drivers (`pvvxblk`, `pvvxscsi`, `pvvxnet`, `pvvxbn`), built from the virtio and Xen code |

A change in `virtio/` or `xen/` usually affects a combined driver too. For example, most of the `pvvxnet` code is in `virtio/virtio_net`. The link scripts, such as `minlinkpvvx.bat`, create links to the shared files: edit the original file, not the link.

The [README](README.md) explains how to build a driver.

## Making a change

- One pull request fixes one problem. Keep unrelated changes, such as formatting, out of it.
- Follow the style of the file you change.
- New files start with an `SPDX-License-Identifier: BSD-2-Clause` line. Contributions are accepted under the [license](LICENSE) of the project.
- Line endings are set by `.gitattributes`. Check that your editor does not convert whole files: the diff must only show your change.
- A change to a driver needs a new driver version. Update every occurrence in the `*_ver.h` file of the combined driver and of the virtio or Xen driver it is built from, in a separate commit.
- If you change a default value, a registry keyword or an INF parameter, say so in the pull request. It can affect existing VMs and the product documentation.

## Commit messages

Use one sentence that starts with the drivers concerned, and says what changes and why:

```text
pvvxscsi: limit the physical breaks to the seg_max and max_sectors read from the device instead of always advertising 128 segments.
```

For a version change:

```text
Bump pvvxnet to 2.6.1.60 and virtio_net to 2.6.1.54.
```

## Testing

Test on a VM that you can lose: a driver bug can stop Windows from starting, or damage data.

- Build the driver for each Windows version concerned, without new warnings.
- Install it on a VM with Windows test signing enabled, then reboot.
- For a bug fix, reproduce the problem without the change, then show that it is gone with the change.
- For storage and network drivers, also test under load, and with Driver Verifier if you can.

In the pull request, write what you tested, on which Windows version and hypervisor, and what you did not test. You do not need to run the Microsoft Hardware Lab Kit (HLK).

## Review

A maintainer reviews every pull request before it is merged. A merged change is not in the published drivers until the next release, because the drivers have to be signed first.
