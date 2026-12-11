# nemIISploit lab VM

A disposable, unpatched Windows Server 2019 evaluation VM for testing `nemi`
against a genuinely vulnerable IIS + ASP.NET Framework target. Everything runs
locally under QEMU/KVM; the guest's port 80 is forwarded to `127.0.0.1:8080`.

Tested host: Linux with KVM, QEMU, and mtools. Guest: Windows Server 2019
Datacenter Evaluation (17763.737) with .NET Framework 4.7.2 (Release 461814),
fully unpatched - `nemi` reports it VULNERABLE in every mode.

> **Isolate this VM.** It is intentionally vulnerable to pre-auth RCE. The
> launcher binds only to localhost and the setup script disables Windows
> Update and the guest firewall. Do not forward its ports anywhere else.

## Files

| File | Purpose |
| --- | --- |
| `boot.sh` | Launch the VM (qcow2 overlay over the eval VHD, USB unattend, hostfwd 8080->80, QMP socket) |
| `unattend/autounattend.xml` | OOBE answer file: computer name `NEMILAB`, `Administrator` / `LabPass123!`, runs `setup-lab.ps1` on first logon |
| `unattend/setup-lab.ps1` | Installs IIS + ASP.NET 4.x features, disables updates/firewall, writes the starter page |
| `vmctl.py` | QMP/HMP helper: `screenshot`, `key ctrl-alt-delete`, `type "text"`, mouse. For driving OOBE if unattend is skipped |

## One-time setup

1. Download the Windows Server 2019 evaluation VHD from Microsoft's eval
   center and place it at `ws2019-eval.vhd` next to `boot.sh` (not committed).
2. Build the unattend USB image the guest scans during OOBE:

   ```sh
   dd if=/dev/zero of=usb-unattend.img bs=1M count=16
   mkfs.vfat usb-unattend.img
   mcopy -i usb-unattend.img unattend/autounattend.xml unattend/setup-lab.ps1 ::
   ```

## Run

```sh
./boot.sh                      # daemonizes; writes qemu.pid and qmp.sock
python3 vmctl.py screenshot /tmp/lab.png   # watch progress
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/   # 200 when IIS is up
```

First boot walks OOBE (the answer file fills it in; if it stalls, drive it
with `vmctl.py`), then `setup-lab.ps1` installs IIS. Wait for HTTP 200.
Each subsequent boot reuses the overlay, so the VM stays unpatched.

## Test

```sh
./nemi.py --yes http://127.0.0.1:8080/            # expect: VULNERABLE, rc=3
./nemi.py --exec-proof --yes http://127.0.0.1:8080/   # IIS APPPOOL\DefaultAppPool
```

Notes from the live lab:

- The app pool compiles each unique payload once; re-running an identical
  request can return HTTP 500 (`INCONCLUSIVE`). Use `iisreset` in the guest
  console to recover.
- Repeated marker sweeps against a single carrier path can poison it; the
  multi-carrier corpus self-heals because the limit is per carrier path.
