# SUSE Virtual Machine Driver Pack (VMDP) for Windows

VMDP provides paravirtualized drivers for Microsoft Windows virtual machines running on KVM and Xen. They give a Windows guest direct access to virtio or Xen devices for storage, network and memory management, instead of slower emulated hardware.

This repository contains the driver source code and the Community builds. The same drivers are used in the commercial SUSE product.

[Latest release](https://github.com/SUSE/vmdp/releases/latest) | [Product documentation](https://documentation.suse.com/sle-vmdp/2.5/) | [Report a problem](https://github.com/SUSE/vmdp/issues) | [Roadmap](https://github.com/SUSE/vmdp/milestones)

On this page: [Quickstart](#quickstart) | [Supported Windows versions](#supported-windows-versions) | [Drivers](#drivers) | [Community and commercial builds](#community-and-commercial-builds) | [Building the drivers](#building-the-drivers) | [Contributing](#contributing) | [License](#license)

## Quickstart

On an existing Windows VM:

1. Download the `VMDP-WIN-<version>-Community.iso` file from the [latest release](https://github.com/SUSE/vmdp/releases/latest), and attach it to the VM as a CD-ROM.
2. In Windows, run `setup.exe` from the CD-ROM as administrator and follow the instructions.
3. Reboot when asked. If the network card is still emulated, shut down the VM and change it to virtio. For the boot disk, read the warning below first.
4. Check the result in Device Manager: the devices are named "SUSE Block Driver for Windows", "SUSE Network Driver for Windows", and so on.

> [!WARNING]
> Do not switch an existing boot disk to virtio right after the setup: Windows can fail to start with bug check 0x7B (inaccessible boot disk). First attach a small secondary virtio disk and check that Windows sees it. Then shut down the VM, remove that disk, and switch the boot disk. See the [product documentation](https://documentation.suse.com/sle-vmdp/2.5/).

For an unattended installation:

```bat
setup.exe /lic_accepted /auto_reboot
```

When you update an existing installation, add `/preserve_net_params`: by default, setup resets the advanced settings of the network adapter.

To install Windows directly on a virtio disk, attach the ISO as a second CD-ROM. On the "Where do you want to install Windows" screen, select "Load driver" and choose the folder that matches your version of Windows. Run `setup.exe` after the installation to get the other drivers.

## Supported Windows versions

| Windows | Folder on the ISO |
|---|---|
| Server 2025, Server 2022, Windows 11 | `Server2022-25-Win11` |
| Server 2019, Windows 10 | `Server2019-Win10` |
| Server 2016 | `Server2016` |

The ISO also contains drivers for Windows Server 2012 and 2012 R2. These drivers have not been updated in the latest releases. In the Community ISO they are signed by SUSE only, so Windows loads them only in test signing mode.

## Drivers

| Driver | Device |
|---|---|
| `pvvxblk` | virtio-blk disks, Xen virtual disks |
| `pvvxscsi` | virtio-scsi controllers, Xen virtual SCSI |
| `pvvxnet` | virtio-net and Xen network cards |
| `pvvxbn` | Memory balloon, Xen bus |
| `virtio_serial` | virtio serial ports, used by the QEMU guest agent |
| `virtio_rng` | virtio random number generator |
| `virtio_fs` | virtio-fs shared folders |
| `fwcfg` | QEMU firmware configuration device |
| `pvcrash_notify` | Reports a Windows crash to the host |

The `pvvx` prefix (para virtual virtio xen) marks the combined drivers, which run on both virtio and Xen devices.

## Community and commercial builds

Both are built from this source code. The main difference is the signature:

- **Community**: published on this page. The drivers are signed by Microsoft (attestation or WHQL) or by SUSE, depending on the driver and the Windows version.
- **Commercial**: part of the SUSE product, with drivers certified by Microsoft (WHQL).

A release can carry different driver versions in the two builds. The [release notes](https://github.com/SUSE/vmdp/releases) give the exact versions and signatures.

Community builds are provided as is. For the commercial product, see the [SUSE documentation](https://documentation.suse.com/sle-vmdp/2.5/).

## Building the drivers

You need Visual Studio 2022 or its Build Tools, with the C++ and Windows driver components, `nuget.exe`, and `sed` in the `PATH` (Git for Windows provides it). The Windows driver kit (WDK) comes from NuGet, see the `nuget restore` step.

Example for `pvvxblk`, for Windows Server 2022, 2025 and Windows 11, from a Developer Command Prompt opened as administrator:

```bat
git clone https://github.com/SUSE/vmdp.git
cd vmdp\pvvx
minlinkpvvx.bat
switch_vcxproj.bat 22
nuget restore pvvxblk\packages.config -PackagesDirectory packages
msb.bat pvvxblk\pvvxblk.vcxproj 11 r 6
```

The driver is written to `pvvxblk\Win11Release\x64`. The parameters of `msb.bat` are the target Windows version (`11`), the configuration (`r` for release, `d` for debug) and the platform (`6` for x64).

- `minlinkpvvx.bat` links the files shared by the virtio, Xen and combined drivers. It is needed once per clone.
- Server 2016 and 2019 use the Visual Studio 2019 projects: `switch_vcxproj.bat 19`, then `msb.bat` with `10` instead of `11`. This needs the Visual Studio 2019 toolset and a matching WDK.
- `build_all.bat` builds all drivers for all versions, and needs every toolchain installed.

A driver that you build yourself is not signed. The INF files are templates: replace their placeholders and sign the package before you install it, and only use it on a test VM with Windows test signing enabled.

More details are in the readme files of the [pvvx](pvvx/readme.txt), [virtio](virtio/readme.txt) and [xen](xen/readme.txt) directories.

## Contributing

Bug reports and pull requests are welcome. In a [bug report](https://github.com/SUSE/vmdp/issues), give the VMDP version, the Windows version, the hypervisor and its version, and the steps to reproduce the problem.

Please do not report security problems in a public issue. Write to [psirt@suse.com](mailto:psirt@suse.com), as described on the [SUSE security page](https://www.suse.com/support/security/contact/).

## License

[BSD-2-Clause](LICENSE)
