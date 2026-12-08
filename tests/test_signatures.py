#!/usr/bin/env python3
"""Offline regex tests. They do not replace on-device testing.

A pattern passes if it matches the raw, percent-decoded OR slash-normalised URI. Which of these a
FortiGate searches is unverified, so a real device may be stricter.

The CORELIGHT cases come from testing/tests/paths.zeek in corelight/cve-2026-142748
(BSD 3-Clause, see THIRD_PARTY_NOTICES.md). All samples are inert.
"""
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import unquote_to_bytes

SIG_FILE = Path(__file__).resolve().parent.parent / "signatures" / "iis-fortigate.sig"

CORELIGHT_SUSPICIOUS = [
    "/.../title%E2%80%9D.txt", "/%EF%BC%82title/.../file.txt", "/..%20/title%E2%80%9C",
    "/....%20%20/title%E2%80%9D", "\\...\\title%E2%80%9D", "/a%2f%2e%2E%2e%5ctitle%e2%80%9d",
    "/%u002e%U002E%u002e/%u201D", "/.../%uFF02", "/%u002e%2e%2e/%e2%80%9c", "/.../\u201c",
    "/%252e%252e%252e/%25E2%2580%259D", "/.../%252525E2%25252580%2525259D", "/..%u0020/%u201c",
    "http://example.invalid/.../%E2%80%9D", "/.../%3Ftitle%E2%80%9D",
    "/.../%E2%80%9D%E2%80%A8sHaReD%20sUb%20nEw", "/.../%u201D%u2028%23End%20ExternalSource",
]

# (expected signature, URI, header block)
SAMPLES = [
    ("DotDir.U20xx", "/...x/%e2%80%a8", ""),
    ("VBCode.URI", "/x%20Shared%20Sub%20a%20End%20Sub", ""),
    ("Cookieless.Traversal", "/(S(x))/../y", ""),
    ("Cookieless.QueryPath", "/(S(x))/a..?\\..", ""),
    ("FullwidthQuote.DotDot", "/../%EF%BC%82", ""),
    ("ExtSource.Breakout", "/ipstest%22,1)%0a", ""),
    ("ExtSource.Breakout", "/a%E2%80%9D,1)%E2%80%A8", ""),
    ("ExtSource.Breakout", "/a%EF%BC%82%EF%BC%8C12UL%20)%C2%85", ""),
    ("ExtSource.Breakout", "/a%u0022,+1)%u000a", ""),
    ("ExtSource.Breakout", "/a%2522%0a,1)%250a", ""),
    ("MultiRange", "/", "Host: a\r\nRange: bytes=0-0,1-1\r\n"),
    ("ShortName.Config", "/WEB~1.CON", ""),
    ("ShortName.Config", "/WEB%u007e1.CON", ""),
    ("ShortName.Config", "/WEB~12%2eCON", ""),
]

BENIGN = [
    ("/index.aspx?q=hello", "Range: bytes=0-1023\r\n"),
    ("/(S(lit3py55t21z5v55))/default.aspx", ""),
    ("/%D7%A9%D7%9C%D7%95%D7%9D.aspx", ""),
    ("/search?q=%e2%80%9chi%e2%80%9d", ""),
    ("/a?f=f(%22x%22,1)", ""),
    ("/docs/report%20(1).pdf", ""),
    ("/~john/page.html", ""),
    ("/a?next=..%2Fhome", ""),
    ("/docs/shared%20subnets%20vs%20backend%20subnets", ""),
    ("/kb/shared%20subroutines%20and%20end%20subs", ""),
    ("/files/report~1.contract.pdf", ""),
    ("/x/BACKUP~2.CONF", ""),
    ("/", "Content-Range: bytes 0-1,2\r\n"),
]


def load():
    sigs = {}
    for line in SIG_FILE.read_text().splitlines():
        name = re.search(r'--name "([^"]+)"', line)[1].split(".", 2)[2]
        sigs[name] = [
            (re.compile(p.encode(), (re.I if "i" in f else 0) | (re.M if "m" in f else 0)), ctx)
            for p, f, ctx in re.findall(r'--pcre "/(.*?)/([a-z]*)"; --context (\w+);', line)
        ]
    return sigs


def hits(sigs, uri, header=""):
    raw = uri.encode()
    decoded = unquote_to_bytes(raw)
    buffers = {"uri": [raw, decoded, decoded.replace(b"\\", b"/")], "header": [header.encode()]}
    return [n for n, rules in sigs.items()
            if all(any(p.search(b) for b in buffers[c]) for p, c in rules)]


def main():
    sigs = load()
    failures = [f"DotDir.Quote missed Corelight case: {u}" for u in CORELIGHT_SUSPICIOUS
                if "DotDir.Quote" not in hits(sigs, u)]
    failures += [f"{want} did not match {u!r}" for want, u, h in SAMPLES if want not in hits(sigs, u, h)]
    failures += [f"false positive on {u!r}: {got}" for u, h in BENIGN if (got := hits(sigs, u, h))]
    # long repetitive URIs must not cause runaway backtracking
    for unit in ("/(a(b))", "shared%20sub%20", "shared sub ", "/...", "\",1"):
        start = time.perf_counter()
        hits(sigs, (unit * 40000)[:32768])
        if (spent := time.perf_counter() - start) > 2:
            failures.append(f"slow on repeated {unit!r}: {spent:.1f}s")
    # the committed signature file must be what build.py produces
    before = SIG_FILE.read_text()
    subprocess.run([sys.executable, str(SIG_FILE.parent.parent / "build.py")], check=True)
    if SIG_FILE.read_text() != before:
        failures.append("signature file was out of date with build.py")
    total = len(CORELIGHT_SUSPICIOUS) + len(SAMPLES) + len(BENIGN)
    print("\n".join(failures) if failures else f"OK: {len(sigs)} signatures, {total} cases")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
