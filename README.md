# nemIISploit — NemesIIS (CVE-2026-142748) checker

**Command line: `nemi`**

`nemIISploit` is a small, dependency-free Python tool (invoked as `nemi`) for
checking whether an IIS server is still vulnerable to **NemesIIS** — the
pre-authentication remote code execution vulnerability in
**IIS + ASP.NET Framework** disclosed on 8 December 2026.

- **CVE:** CVE-2026-142748
- **CVSS:** 9.8 (Critical) — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **Affected:** IIS with ASP.NET Framework, Windows Server 2012 through 2025
- **Not affected:** ASP.NET Core / .NET 5+ (the bug is in the .NET Framework
  runtime-compilation pipeline)
- **Patch:** Microsoft security updates released 2026-12-08 (see the matrix below)
- **Status:** Exploited in the wild; public PoC available
- **Version:** 1.0 — marker-first probing, body marker, retries, Host override,
  `--paranoid` preset (see the reliability playbook below)

> **Out of scope:** This tool checks only CVE-2026-142748 (NemesIIS). Microsoft also
> disclosed CVE-2026-105519, a separate IIS path-equivalence / authorization-bypass
> issue, in the same timeframe. A clean result here says nothing about that CVE.

> **Authorization:** Only run this against systems you own or are explicitly
> authorized to test. The active check sends the published exploit request and
> executes code in the target's ASP.NET worker process. The payloads used here only
> set a response header, read the worker identity, or run one of the fixed,
> read-only proof commands — they do not accept arbitrary commands, write files,
> or persist — but this is still a real RCE trigger. Get written scope and change
> approval before pointing it at production.

---

## What the check does

NemesIIS chains three logic bugs in IIS/ASP.NET:

1. **Triple-dot path traversal** — legacy .NET path handling (`UseLegacyPathHandling`,
   on by default when the app targets < 4.6.2) turns `...` into `..`, and the
   "suspicious path" check can be bypassed with an overlong path.
2. **Cookieless-session rewrite bug** — `aspnet_filter.dll` keeps a stale query
   pointer when a traversal precedes `?`, letting `\..\` sequences and a colon be
   smuggled into the ASP.NET `FilePath`.
3. **VB.NET compiler injection** — `#ExternalSource("filename", line)` is emitted
   without escaping the filename. Fullwidth quotes (`%E2%80%9C` / `%E2%80%9D`) break
   out of the string and U+2028 (`%E2%80%A8`) acts as a newline. Any `.aspx` page
   that lacks a `Language` directive compiles as VB.NET, including the compressed
   `default.aspx` files under `C:\Windows\WinSxS`.

The tool sends the one-shot request from the Searchlight Cyber writeup. Payload
modes are selected with `--proof` (or the shorthand flags) and defined in one
`PAYLOADS` registry in the code:

| Mode | Injected code | Response evidence |
|---|---|---|
| `marker` (default) | `r.Headers("X-Marker") = "<random 12-char nonce>"` | `X-Marker: <nonce>` |
| `exec-proof` (`--proof identity`) | `r.Headers("X-Marker") = "<nonce>:" & WindowsIdentity.GetCurrent().Name` | `X-Marker: <nonce>:iis apppool\defaultapppool` |
| `whoami` | `Exec("whoami.exe")`, first stdout line appended to `X-Marker` | `X-Marker: <nonce>:iis apppool\defaultapppool` |
| `hostname` | `Exec("hostname.exe")` | `X-Marker: <nonce>:WIN-ABC123` |
| `ipconfig` | `Exec("ipconfig.exe")` (second stdout line) | `X-Marker: <nonce>:Windows IP Configuration` |
| `net-user` | `Exec("net user")` (second stdout line) | `X-Marker: <nonce>:User accounts for \\\\WIN-ABC123` |
| `net-user-admin` | `Exec("net user administrator")` | `X-Marker: <nonce>:User name                    Administrator` |
| `systeminfo` | `Exec("systeminfo.exe")` (second stdout line) | `X-Marker: <nonce>:Host Name:                 WIN-ABC123` |
| `hotfix` | `Exec("wmic qfe get HotFixID")` (second stdout line) | `X-Marker: <nonce>:KB5034439` |

The nonce and the proof output are separated by `:` (not `|`), and VB string
concatenation uses `&` (not `+`): on real targets a `|` or `+` anywhere in the
request path defeats the exploit (the legacy path check rejects it), while
`\`, `/`, `?` and `*` are rejected by ASP.NET request validation. `:` and `&`
are safe in every tested configuration, including Windows Server 2019.

All `Exec` modes go through `CreateObject("WScript.Shell").Exec(...)` and return
one line of stdout. Commands are invoked by relative name (`whoami.exe`,
`net user`, `wmic qfe get HotFixID`, …) because the request path cannot carry
the backslashes an absolute path would need, and `System32` is on the app-pool
`PATH`; `ipconfig`, `net user`, `systeminfo` and `wmic` print a blank first
line, so those modes read the second stdout line. `exec-proof` returns the same
identity string `whoami.exe` would print without spawning a process. The command
strings are hard-coded — the tool does not accept arbitrary commands, does not
spawn a shell, does not write files, and has no network callback. If you need
post-exploitation, that is a separate authorization and tooling decision.

### Marker-first probing (default for every non-marker mode)

The marker payload is the shortest and simplest one (156 decoded characters, no
process spawn, no WSH). For `--exec-proof`, `--whoami`, and all other proof modes
the tool therefore works in two phases:

1. **Probe** — each carrier/depth is probed with the exact published marker PoC.
2. **Proof** — the moment a probe returns the marker, the selected proof is sent
   to that *same* carrier/depth and nowhere else.

Consequences:

- A target that answers the marker probe **cannot** be reported `NOT_VULNERABLE`
  just because the proof command was blocked (WSH unregistered, AppLocker/WDAC
  denying child processes, PowerShell constrained language mode, `whoami.exe`
  not on `PATH`). The result stays `VULNERABLE`, `execution_context` is `null`,
  and a note explains that the proof command appears blocked.
- Fewer long payloads hit the wire: on a vulnerable host only one proof request
  is sent, on a patched host none at all.
- A carrier/depth that is exploitable for the marker is assumed exploitable for
  the proof, because the padding structure is identical and the marker payload
  is strictly shorter — the only new failure mode is the command itself, which
  is exactly what the marker-first design tolerates.

Use `--no-marker-probe` to send the selected proof payload directly instead.
This is only useful if you have a specific reason to distrust the marker
payload on a particular target.

### Point-and-fire behavior (default)

`nemi <url>` needs no tuning. Three automatic layers make that safe:

- **Auto-depth** — every carrier is probed at the published depth 8 first. If the
  round comes back all 404, the sweep escalates through depths 12, 16, 20, 6, 4, 3
  (larger depths first: the app may live deeper). If every request was bounced
  with a 400 that lacks ASP.NET indicators, it escalates shortest-first
  (3, 4, 6, …) to test for a URL-length limit at an intermediary. Blocked or
  server-error patterns are never re-tried — escalation cannot help there.
  Passing `--depths` pins a fixed set and disables this.
- **Auto-prefix** — the target URL's path is used as the application prefix
  (`nemi https://host/app` tests `/app`; a trailing page filename is dropped;
  `--prefix` overrides).
- **Self-diagnosis** — when nothing executed, the response pattern is explained
  instead of leaving you to guess:

| Pattern | Verdict |
|---|---|
| Uniform 400 + ASP.NET headers + 11-byte `Bad Request` body | `NOT_VULNERABLE`, "December 2026 CU signature" (verified against a KB5139772-patched host) |
| Uniform 400 from ASP.NET with any other body | `INCONCLUSIVE` — request validation/app filter fired before execution; verify patch level |
| Uniform 400 **without** ASP.NET indicators | `INCONCLUSIVE` — rejected by an intermediary (WAF/proxy/gateway) or IIS itself; not evidence of patching |
| Mixed 404/400 where the 400s are strictly longer requests | `INCONCLUSIVE` — URL-length limit at an intermediary; the scan cannot see the origin |
| Baseline 404 and every probe 404 | `NOT_VULNERABLE` with a "nothing responded at this path — check the URL/prefix" note |

The diagnosis and full notes are in the JSON output (`diagnosis`, `notes`) and in
the human report.

With `--body-marker`, the payload additionally calls `r.Write(...)` with the
same value it puts in `X-Marker`, so the check also works behind proxies that
strip custom response headers. The written value is prefixed with an ASCII quote
(`Chr(34)`), which can never appear in an error page that echoes the request URL
(every quote in the URL is percent-encoded, fullwidth ones as `%E2%80%9C`) — so
an echoed 404 page cannot produce a false positive. Exec modes write the
body-only form (no `X-Marker` header) to stay inside the payload budget; marker
mode writes both.

`whoami.exe` is the real Windows binary, not a shell builtin: it lives at
`C:\Windows\System32\whoami.exe` (and `C:\Windows\SysWOW64\whoami.exe` on 64-bit
Windows, used by 32-bit worker processes through filesystem redirection), ships
with the OS on all currently supported Windows versions (Vista / Server 2008
onward), and prints `DOMAIN\user`. Typing `whoami` in cmd or PowerShell runs that
same executable.

[whoami-docs]: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/whoami

### Payload budget

The injected VB payload becomes the `#ExternalSource` filename. On real targets
the compile fails once the decoded payload exceeds **254 characters**, so the
tool refuses anything longer (`--max-component`, default 254). The shipped
payloads use:

| Mode | Decoded payload | Request-target (depth 8) | With `--body-marker` (decoded / target) |
|---|---|---|---|
| `marker` | 156 | ~545 bytes | 188 / ~603 bytes |
| `exec-proof` | 217 | ~592 bytes | 220 / ~614 bytes |
| `whoami` | 222 | ~629 bytes | 225 / ~651 bytes |
| `hostname` | 224 | ~631 bytes | 227 / ~653 bytes |
| `net-user` | 234 | ~643 bytes | 237 / ~665 bytes |
| `net-user-admin` | 234 | ~645 bytes | 237 / ~667 bytes |
| `ipconfig` | 238 | ~645 bytes | 241 / ~667 bytes |
| `systeminfo` | 240 | ~647 bytes | 243 / ~669 bytes |
| `hotfix` | 247 | ~660 bytes | 250 / ~682 bytes |

These limits were measured against a vulnerable Windows Server 2019 (1809,
.NET 4.7.2) box: 254 characters land, 255 fail. The request-target is longer
than the decoded payload because the fullwidth quotes and spaces percent-encode
to 9 and 3 characters respectively. `--body-marker` adds 3 decoded characters
to exec modes (`Chr(34)&` around the `r.Write` value) and 32 to marker mode
(which writes both the header and the body). The exec payloads use a single
`:`-merged statement line and a chained `CreateObject(...).Exec(...)` call,
which is what keeps every mode under the 254-character limit.

The nonce is random per run, so a cached response or another scanner's result cannot
produce a false positive.

### WinSxS corpus and depth

The exploit must land on a compressed `default.aspx` in a WinSxS component whose name
includes the .NET build version. The tool ships a corpus of **51 known component
paths** (x86, amd64, arm64, including the older `netfx-aspnet_webadmin` 10.0.x /
6.3.9600 carriers) and adjusts the traversal depth automatically:

- **Default (point and fire)**: every carrier is probed at the published depth 8
  first. If nothing responds, the sweep escalates through depths 12, 16, 20, 6, 4, 3
  on its own - larger depths first when the application may simply live deeper,
  shortest first when the evidence suggests a URL-length limit at an intermediary.
- `--paths common` (default) tries 30 prioritized paths; `--paths all` tries all 51.
- `--depths 8,12,16` pins a fixed depth set and disables the automatic escalation.
- `--thorough` is shorthand for `--paths all --depths 8,12,16`.
- `--paranoid` is shorthand for `--paths all --depths 8,12,16,20`.

The application prefix is automatic too: `nemi https://iis.example.com/app` tests
`/app` (a trailing page filename such as `/app/default.aspx` is dropped); an
explicit `--prefix` overrides the URL path.

If a target uses a carrier not in the corpus, get the exact name from the host and
pass it with `--winsxs` or `--paths-file`:

```powershell
Get-ChildItem C:\Windows\WinSxS -Directory -Filter '*netfx*aspnet_webadmin*' |
  Select-Object -ExpandProperty Name
```

### Reliability playbook

No remote check is literally bulletproof, but these layers remove every known
false-negative mechanism except a WAF that answers deceptively:

| Layer | What it handles | Default |
|---|---|---|
| Marker-first probing | Blocked proof commands (WSH/AppLocker/PowerShell policy) can no longer mask a vulnerable host | on |
| Auto-depth escalation | Deeper site roots / wrong traversal depth — no manual `--depths` tuning | on (8 → 12,16,20,6,4,3) |
| Auto-prefix | Applications under a sub-path — point nemi at the URL you have | on |
| Self-diagnosis | Uniform 400/404 patterns are explained (patched CU, intermediary, URL-length limit, wrong path) and interference becomes `INCONCLUSIVE`, not a false negative | on |
| `--body-marker` | Proxies/CDNs that strip the `X-Marker` response header | off |
| `--retries N` | Transient connection errors, reset connections, TLS hiccups | 2 |
| `--host HOST` | Virtual-host routing behind a reverse proxy or CDN (Host must match the vhost) | off |
| `--paths common/all` | Carrier variance between .NET builds and architectures | common (30) |
| `--depths` / `--thorough` / `--paranoid` | Pin a fixed depth set or widen coverage | auto |
| `--max-requests` | Safety cap; truncation forces `INCONCLUSIVE`, never a silent negative | 500 |
| `--delay` | Rate-limited environments (HTTP 429) | 0 |

Recommended tiers:

```bash
# 1. Point and fire (auto-depth, auto-prefix, self-diagnosing)
nemi https://iis.example.com

# 2. Standard assessment (proof + header/body oracles + retries)
nemi --whoami --body-marker https://iis.example.com

# 3. Maximum coverage for a client report
nemi --paranoid --body-marker https://iis.example.com
```

If a scan comes back `INCONCLUSIVE` (403/429), re-test from an allowed source
address, add `--delay 1`, and try `--host` if the target is behind a CDN. If a
scan comes back `NOT_VULNERABLE` but the host is believed unpatched, verify the
patch level on the host directly (see below) before concluding it is safe.

---

## Install / run

Requires Python 3.9+. No third-party packages.

The script is `nemi.py`; the command name is `nemi`. Either run it in place or
put it on your `PATH` under the command name (the examples below assume `nemi`):

```bash
chmod +x nemi.py
sudo ln -sf "$PWD/nemi.py" /usr/local/bin/nemi   # or: alias nemi=./nemi.py
nemi --help
```

### Fingerprint only (no exploit request)

```bash
nemi --fingerprint-only https://iis.example.com
```

### Marker check (default)

```bash
nemi https://iis.example.com
```

### Execution-context proof (whoami equivalent)

```bash
nemi --exec-proof https://iis.example.com
```

### Literal whoami.exe execution proof

```bash
nemi --whoami https://iis.example.com
```

This runs `whoami.exe` in the worker process and returns its output in the
`X-Marker` response header. The command is fixed; there is no way to pass a
different command. If the target's AppLocker/WDAC policy blocks child processes
or WSH is unregistered, the marker-first probe still reports `VULNERABLE` and a
note explains that the proof command appears blocked.

### Other execution proofs

```bash
nemi --proof hostname https://iis.example.com
nemi --proof ipconfig https://iis.example.com
nemi --proof net-user https://iis.example.com
nemi --proof net-user-admin https://iis.example.com
nemi --proof systeminfo https://iis.example.com
nemi --proof hotfix https://iis.example.com
```

These run the named built-in, read-only command in the worker process and put
one line of its output in `X-Marker`. `hotfix` returns the first `KB…` entry
from `wmic qfe get HotFixID` (useful for patch verification). All fit the
254-character payload budget (217–247 decoded). Because of marker-first probing,
these modes still report `VULNERABLE` if the marker probe succeeds but the
command returns no output. They are not a stager: the command strings are built
into the tool.

Absolute-path variants and PowerShell pipelines are gone: the request path
cannot carry `\` or `|`, and the 254-character filename limit leaves no room
for `Chr(92)`-built paths, so every command is invoked by relative name
(`System32` is on the app-pool `PATH`).

### Full corpus, multiple depths

```bash
nemi --paths all --thorough https://iis.example.com
nemi --paranoid https://iis.example.com   # adds depth 20
```

### Header-stripping proxies

```bash
nemi --body-marker --whoami https://iis.example.com
```

Writes the marker/proof value into the response body as well as the header. Add
`--host app.example.com` when the target is reached through a reverse proxy or
CDN that routes by the Host header.

### Dry run (print the exact requests, no connection)

```bash
nemi --dry-run --exec-proof https://iis.example.com
```

Shows the marker probes and one example proof request (sent only after a probe
hits at that carrier).

### Multiple targets

```bash
nemi --targets-file targets.txt --json
```

`targets.txt` accepts one URL per line (`#` comments allowed). Bare hostnames are
treated as `http://`.

### Sub-application

The target URL's path is used as the application prefix automatically:

```bash
nemi https://iis.example.com/app           # tests /app
nemi https://iis.example.com/app/default.aspx   # page filename dropped -> /app
nemi --prefix other https://iis.example.com/app # explicit --prefix overrides
```

### Options

| Option | Meaning |
|---|---|
| `--proof MODE` | Select a payload mode: `marker`, `identity`, `whoami`, `hostname`, `ipconfig`, `net-user`, `net-user-admin`, `systeminfo`, `hotfix` |
| `--exec-proof` | Alias for `--proof identity` (read-only; no arbitrary commands) |
| `--whoami` | Alias for `--proof whoami` (fixed command) |
| `--paths {common,all}` | WinSxS corpus: 30 prioritized paths (default) or all 51 |
| `--paths-file FILE` | Load a custom WinSxS component list |
| `--winsxs PATH` | Additional WinSxS component path to try (repeatable) |
| `--depths LIST` | Pin a fixed set of traversal depths (default: automatic — depth 8 first, then `12,16,20,6,4,3` when nothing responds) |
| `--thorough` | Shorthand for `--paths all --depths 8,12,16` |
| `--paranoid` | Maximum coverage: `--paths all --depths 8,12,16,20` |
| `--no-marker-probe` | Send the selected proof directly instead of probing with the marker PoC first |
| `--body-marker` | Also write the marker/proof value into the response body (survives header-stripping proxies) |
| `--retries N` | Retries per request on connection errors (default: 2; 0–10) |
| `--host HOST` | Override the Host header for virtual-host routing behind a proxy/CDN |
| `--max-requests N` | Safety cap on exploit attempts per target (default: 500) |
| `--max-component N` | Decoded VB payload ceiling (default: 254 — the `#ExternalSource` filename limit measured on real targets) |
| `--delay SEC` | Sleep between attempts (default: 0) |
| `--no-stop` | Continue enumerating after the first vulnerable result |
| `--prefix PATH` | Application path prefix; default: derived from the target URL's path |
| `--marker MARKER` | Fixed 12-character marker (`[A-Za-z0-9_-]`); default random |
| `--timeout SEC` | Per-request timeout, default 20 |
| `--insecure` / `-k` | Disable TLS certificate verification (self-signed/expired certs) |
| `--fingerprint-only` | Do not send the exploit request |
| `--dry-run` | Print the request(s) without connecting |
| `--json` | Machine-readable output |
| `--yes` / `-y` | Skip the interactive authorization confirmation |
| `--show-patches` | Print the Microsoft patch matrix |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | All targets responded and none were vulnerable |
| 2 | No vulnerable targets, but at least one inconclusive/error |
| 3 | At least one target was vulnerable |
| 1 | Usage or operational error |

### JSON output

`--json` prints a list of per-target result objects. Key fields:

| Field | Meaning |
|---|---|
| `tool` / `version` | `nemIISploit` and its version, for report provenance |
| `result` | `VULNERABLE`, `NOT_VULNERABLE`, `INCONCLUSIVE`, `ERROR`, `FINGERPRINT_ONLY`, or `DRY_RUN` |
| `mode` | Selected payload mode (`marker`, `whoami`, ...) |
| `marker_probe` | `true` when the marker-first strategy was used (all non-marker modes unless `--no-marker-probe`) |
| `body_marker` | `true` when `--body-marker` was used |
| `execution_context` | Proof output (whoami line, hostname, hotfix ID, ...); `null` when the proof returned nothing or was not sent |
| `checks[]` | One entry per request: `phase` (`probe`/`proof`), `mode`, `winsxs`, `depth`, `request_target`, `status`, `classification`, `marker_found`, `body_hit`, `marker_header`, `note`, `response_headers` (credentials redacted) |
| `diagnosis` | `patched-signature`, `aspnet-rejected`, `rejected-before-aspnet`, `url-length-limit`, `no-app-at-path`, or `null` |
| `auto_depth` | `true` when the automatic depth escalation was active |
| `notes` | Human-readable explanations: diagnoses, blocked proof commands, WAF blocks, truncation, prefix overrides |
| `truncated` | `true` when `--max-requests` stopped enumeration early |
| `baseline` / `aspnet_detected` / `aspnet_version` | Fingerprint from the initial benign request |

The per-request `phase` tags make marker-first runs self-explaining: a
`VULNERABLE` result usually shows one `[probe]` hit followed by one `[proof]`
request, and `checks[-1].classification` tells you whether the proof command
itself returned output.

---

## Interpreting results

### `VULNERABLE`

The response contained a matching marker. In marker mode this proves the
injected VB.NET code executed in the ASP.NET worker process. In exec-proof mode
the marker also carries the worker identity (for example
`iis apppool\defaultapppool`), which is the same string `whoami` prints. In the
command modes it carries the actual output of `whoami.exe`, `hostname.exe`,
`ipconfig.exe`, `net.exe user`, or `systeminfo.exe`, which is direct proof that
a process was launched on the target. Treat this as a critical,
internet-exploitable RCE and emergency-patch.

With marker-first probing, a `VULNERABLE` result with `execution_context: null`
means the marker probe confirmed code execution but the selected proof command
returned no output — read the note in the report (typically WSH/AppLocker/
PowerShell policy blocking the command). The vulnerability is confirmed either
way; only the demonstration output is missing. With `--body-marker`, the marker
may arrive in the response body instead of the header when a proxy strips
`X-Marker`; the report says so explicitly.

### `NOT_VULNERABLE`

The request reached the server but no marker was returned across the attempted
corpus/depths. This is consistent with:

- the December 2026 .NET Framework security update being installed,
- the `Switch.System.IO.UseLegacyPathHandling=false` mitigation being applied,
- a WAF/proxy that returned a deceptive 200/404 without passing the request to IIS, or
- a carrier path/depth not covered by the attempted set.

It is **not** proof of patching by itself — read the printed diagnosis. A
uniform 400 carrying ASP.NET indicators and an 11-byte `Bad Request` body is
the verified December 2026 CU signature and can be trusted as patched. In
non-marker modes it means the marker probe (not just the proof command) found
no execution on any attempted carrier/depth, which is strong evidence — but
still confirm the patch level on the host (see below). If the first pass used
the common set, re-run with `--paths all --paranoid`, and add `--body-marker`
in case a proxy strips the `X-Marker` header.

### `INCONCLUSIVE`

The check could not decide. Common causes:

- HTTP 403/429 — a WAF, reverse proxy, or rate limiter blocked the request,
- HTTP 400 without ASP.NET indicators — an intermediary rejected the exploit
  request before it reached IIS (self-diagnosis: `rejected-before-aspnet`),
- HTTP 400 from ASP.NET that does not match the December 2026 CU signature
  (self-diagnosis: `aspnet-rejected`),
- a URL-length limit at an intermediary (`url-length-limit`: short requests
  reach the origin, long ones are bounced),
- an `X-Marker` header with an unexpected value (another scanner or proxy),
- the enumeration was truncated by `--max-requests`,
- a connection/TLS error.

A WAF block is not evidence of patching. Re-test from an allowed source or verify
the host directly.

### `ERROR`

The baseline or every active request failed operationally (DNS, connection
refused, TLS, timeout) after exhausting `--retries` attempts. Check the target
and network path; raise `--retries` (up to 10) or `--timeout` for slow links.

**TLS certificate errors:** targets in assessment scope often present
self-signed, expired, or internal-CA certificates. Re-run with `--insecure`
(or `-k`) to skip certificate verification — the check itself is unaffected,
because it relies on the response marker, not on the certificate.

### Note on `X-AspNet-Version`

`X-AspNet-Version: 4.0.30319` confirms ASP.NET Framework and is a useful
applicability signal. Its absence does **not** prove the target is safe — headers
are often stripped — so the active check remains authoritative. ASP.NET Core does
not set this header and is not affected by NemesIIS.

---

## Patch status

Microsoft fixed CVE-2026-142748 on **8 December 2026**. The fixed builds below come
from Microsoft's Security Update Guide (CVRF, 2026-Dec).

| KB | Fixed build | Affected products |
|---|---|---|
| KB5138063 | 2.0.50727.9192 | .NET 3.5 on Windows 11 26H1 |
| KB5134786 | 2.0.50727.8990 AND 4.7.4152.0 | .NET 3.5 + 4.6.2/4.7/4.7.1/4.7.2 on Windows 10 1607, Server 2016 |
| KB5137290 | 2.0.50727.9077 AND 4.7.4152.0 | .NET 3.5 + 4.6.2/4.7/4.7.1/4.7.2 on Server 2019, Windows 10 1809 |
| KB5137289 | 2.0.50727.9077 AND 4.8.4813.0 | .NET 3.5 + 4.8 on Windows 10 1809, Server 2019 |
| KB5137288 | 2.0.50727.9192 AND 4.8.4813.0 | .NET 3.5 + 4.8 on Windows 10 21H2/22H2 |
| KB5137287 | 2.0.50727.9192 AND 4.8.4813.0 | .NET 3.5 + 4.8 on Windows Server 2022 |
| KB5137285 | 2.0.50727.9192 AND 4.8.9366.0 | .NET 3.5 + 4.8.1 on Windows 10 21H2/22H2 |
| KB5137282 | 2.0.50727.9192 AND 4.8.9366.0 | .NET 3.5 + 4.8.1 on Windows 11 24H2/25H2, Server 2025 |
| KB5137299 | 2.0.50727.9192 AND 4.8.10011.0 | .NET 3.5 + 4.8.1 on Windows 11 26H2 |
| KB5137284 | 2.0.50727.9192 AND 4.8.9366.0 | .NET 3.5 + 4.8.1 on Windows Server 2022 |
| KB5137295 | 4.8.4813.0 | .NET 4.8 on Windows 10 1607, Server 2016 |
| KB5137297 | 4.8.9366.0 | .NET 4.8.1 on Windows 11 26H1 |

Run `nemi --show-patches` for a copy-pasteable version with the matching
`Get-HotFix` command.

### On-host verification

From an elevated PowerShell prompt on the IIS server:

```powershell
# Installed hotfixes
Get-HotFix | Where-Object {
  $_.HotFixID -in @('KB5138063','KB5134786','KB5137290','KB5137289','KB5137288',
                    'KB5137287','KB5137285','KB5137282','KB5137299','KB5137284',
                    'KB5137295','KB5137297')
}

# .NET Framework 4.x release
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' |
  Select-Object Release, Version

# File version of the ASP.NET runtime
(Get-Item 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll').VersionInfo.FileVersion
```

Also confirm the app pool is running **ASP.NET Framework** (not ASP.NET Core) and
that `aspnet_filter.dll` / cookieless-session handling is enabled (default).

---

## Mitigation if patching is delayed

Microsoft and Searchlight describe an interim mitigation: disable legacy path
handling. Add this to the application's `web.config` inside the existing
`<appSettings>` section:

```xml
<appSettings>
  <add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="false"/>
</appSettings>
```

Or in `Aspnet.config`:

```xml
<runtime>
  <AppContextSwitchOverrides value="Switch.System.IO.UseLegacyPathHandling=false" />
</runtime>
```

Run `iisreset` after the change. Test the application first — this is a
compatibility switch, and older applications may behave differently. The security
update is the preferred fix.

---

## Limitations and false negatives

- **WAF/proxy in front of IIS.** Cloudflare, Akamai, Imperva, etc. may block or
  normalize the request. A 403/blocked response is inconclusive, not "patched".
  Use `--delay` to avoid rate limiting.
- **Carrier path variance.** The corpus covers 51 known component paths. If a target
  uses a build not in the corpus, get the exact name on the host (PowerShell above)
  and pass it with `--winsxs` or `--paths-file`.
- **Web root depth.** The default depth is 8, which covers `C:\inetpub\wwwroot` and
  roots up to 8 levels deep. Use `--depths 8,12,16` (or `--thorough`) for deeper
  application roots such as SharePoint or WSUS; `--paranoid` adds depth 20.
- **Site on a non-system drive.** The chain traverses to `C:\Windows\WinSxS`. If
  the application lives on another drive, the traversal will not resolve.
- **Request length.** Request-targets range from ~545 bytes (`marker`) to ~660
  bytes (`hotfix`); see the payload table above. Some proxies/WAFs reject long
  URIs before IIS sees them.
- **Payload budget.** The injected VB payload must stay at or below the
  `--max-component` ceiling (default 254 decoded characters; shipped payloads
  use 156–250). The 254 figure is the `#ExternalSource` filename limit measured
  against a vulnerable Windows Server 2019 host — see "Payload budget" above.
- **One compile per payload.** Each unique payload (nonce + code) compiles once
  per app-pool lifetime and carrier path; re-sending the identical payload
  returns HTTP 500, which the tool reports as `INCONCLUSIVE` (never as
  `NOT_VULNERABLE`). Re-running draws a fresh nonce by default, so this only
  matters with a fixed `--marker`.
- **Command-mode caveats.** All `Exec` modes use `WScript.Shell.Exec`, which
  requires WSH to be registered and the app-pool identity to be allowed to launch
  the target binary. Hardened servers may block child-process creation with
  AppLocker/WDAC, and EDR/AV products often flag `w3wp.exe` spawning
  `whoami.exe`/`hostname.exe`/`ipconfig.exe`/`net.exe`/`systeminfo.exe`. Thanks
  to marker-first probing this no longer causes a false negative: the marker
  probe still reports `VULNERABLE`, with `execution_context: null` and a note
  that the proof command appears blocked. The full-path modes also embed
  backslashes in the request path; if one fails while `--whoami` works, the
  target's path normalization rejected the absolute-path form.
- **Headers stripped.** If a proxy removes `X-Marker`, a header-only check can
  miss a vulnerable target. Use `--body-marker` to add a body oracle; the nonce
  is written wrapped in the payload's fullwidth quotes, so an error page that
  echoes the request URL cannot false-positive.
- **Backslash in header values.** The exec-proof and command-mode header values
  can contain backslashes (for example `iis apppool\defaultapppool` or
  `\\COMPUTERNAME`). If a proxy rejects or rewrites the backslash, use marker
  mode or `--body-marker`.
- **Detailed errors disabled.** Remote version fingerprinting is unreliable; the
  active check is the only dependable remote test. This is why the tool triggers
  the vulnerability rather than just reading headers.

---

## Hunting / detection

The request is distinctive and easy to spot in IIS logs and network sensors:

- A very long request-target (>500 bytes) containing `%E2%80%9C`/`%E2%80%9D`
  (fullwidth quotes), `%E2%80%A8` (line separator), `/(X(A))/`, and `...`
  traversal segments.
- `X-Marker` in a response header is a direct indicator of successful exploitation.
- With `--body-marker`, the nonce (or `nonce:output`, prefixed by an ASCII
  quote `"` in the body) can also appear in the response **body**; the marker
  probe is always the exact published PoC, so a header-less 200 with a
  12-char `nemi*` token in the body is the same signal.
- VulnCheck published Snort/Suricata rules in their advisory; the key pattern is a
  URI containing `%E2%80%9[CD]` or `%EF%BC%82` together with `%E2%80%A[89]`.

Recommended telemetry: IIS logs (sc-status, cs-uri-stem, cs-uri-query), WAF logs,
and EDR on `w3wp.exe` spawning unusual child processes or writing to
`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files`.

---

## Lab

[`lab/`](lab/README.md) contains a QEMU/KVM lab recipe for an unpatched
Windows Server 2019 evaluation VM with IIS + ASP.NET 4.x — the environment
used to verify every mode of this tool end-to-end against a real target
(`boot.sh`, unattend files, `setup-lab.ps1`, and a QMP control helper; the
8 GB eval VHD itself is not included). The launcher binds the guest to
`127.0.0.1:8080` only. Use it to reproduce results safely instead of testing
against production systems.

The lab also documents the negative test: layering an overlay, installing the
2026-12 .NET Framework cumulative update via Windows Update (KB5139772, which
installs hotfix KB5137290 and brings `System.Web.dll` to 4.7.4152.0), and
confirming that the same target then reports `NOT_VULNERABLE` with exit code 0
from every mode.

---

## References

- Searchlight Cyber, "NemesIIS: The Path to RCE in Microsoft IIS" —
  https://www.slcyber.io/research/nemesiis-writeup
- Searchlight Cyber advisory — https://www.slcyber.io/research/nemesiis
- VulnCheck analysis and detection rules —
  https://www.vulncheck.com/blog/cve-2026-142748-nemesiis
- Microsoft Security Update Guide, CVE-2026-142748 —
  https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
- NVD — https://nvd.nist.gov/vuln/detail/CVE-2026-142748

---

## Disclaimer

`nemIISploit` (command: `nemi`) is provided for authorized security assessment
and defensive validation only. You are responsible for obtaining permission
before testing any system you do not own. The authors assume no liability for
misuse or damage.
