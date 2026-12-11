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
| `patch-guest.ps1` | Patches the guest via Windows Update (installs the 2026-12 .NET Framework CU), logs to `C:\inetpub\wwwroot\patch-status.txt` |
| `gate.py` | Simulates a length-limiting intermediary in front of the VM (empty-body 400 over N bytes) to exercise the tool's self-diagnosis |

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

`DISK=<file> ./boot.sh` boots a different overlay (see below).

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

## Verify the patched path (NOT_VULNERABLE)

To test the tool's negative result against a genuinely patched host without
losing the unpatched VM, layer an overlay and patch a copy:

```sh
qemu-img create -f qcow2 -b overlay.qcow2 -F qcow2 patched.qcow2
DISK=patched.qcow2 ./boot.sh
```

Then serve `patch-guest.ps1` to the guest and run it in an elevated
PowerShell on the guest desktop (the guest reaches the host at `10.0.2.2`):

```sh
python3 -m http.server 8000          # on the host, from this directory
# in the guest console:
iex ((New-Object Net.WebClient).DownloadString('http://10.0.2.2:8000/patch-guest.ps1'))
```

It re-enables Windows Update, installs the 2026-12 .NET Framework cumulative
update, and logs progress to `http://127.0.0.1:8080/patch-status.txt`.
Measured on WS2019 + .NET 4.7.2: WU package **KB5139772** installs hotfix
**KB5137290** (the fix listed by `nemi --show-patches`) and brings
`System.Web.dll` to **4.7.4152.0**. After the reboot:

- the exact marker request that returned `X-Marker` pre-patch now gets
  HTTP 400 with no execution;
- every `nemi` mode reports `NOT VULNERABLE` with exit code 0 (marker-first
  probing means no proof payload is ever sent to the patched host).

Boot the default overlay again to return to the unpatched lab
(`patched.qcow2` only holds the patch experiment and can be deleted).

## Intermediary simulation (self-diagnosis test)

`gate.py` forwards to the VM but rejects request-targets over a byte limit with
an Envoy-style empty 400, so you can verify the tool's auto-depth escalation and
diagnosis against a real origin:

```sh
python3 gate.py 8081 510 &     # depth-3 requests (495 B) pass, 545 B ones bounce
nemi --yes http://127.0.0.1:8081/          # -> VULNERABLE at depth 3 (self-healed)
python3 gate.py 8082 490 &     # nothing passes
nemi --yes http://127.0.0.1:8082/          # -> INCONCLUSIVE, diagnosis: rejected-before-aspnet
```
