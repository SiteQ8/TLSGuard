"""Prints the results, for people or as JSON."""
from __future__ import annotations

import json
import re
from typing import List, Optional

from .models import HostAudit

_COLORS = {
    "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
    "green": "\033[32m", "teal": "\033[36m", "yellow": "\033[33m",
    "red": "\033[31m", "bred": "\033[1;31m",
}

_GRADE_COLOR = {
    "A+": "green", "A": "green", "B": "teal", "C": "yellow",
    "F": "bred", "ERR": "red", "?": "dim",
}

_SEV_COLOR = {
    "critical": "bred", "high": "red", "medium": "yellow", "low": "teal",
}


def _c(key: str, on: bool) -> str:
    return _COLORS.get(key, "") if on else ""


def _protocol_cell(name: str, status: str, on: bool) -> str:
    old = name in ("SSL 3.0", "TLS 1.0", "TLS 1.1")
    if status == "untested":
        color = "dim"
    elif old:
        color = "red" if status == "supported" else "dim"
    else:
        color = "green" if status == "supported" else "red"
    word = {"supported": "on", "refused": "off", "untested": "untested"}[status]
    return f"{name} {_c(color, on)}{word}{_c('reset', on)}"


def _count(n: int, one: str) -> str:
    return f"{n} {one}" if n == 1 else f"{n} {one}s"


def _fit(head: str, parts: List[str], between: str, width: Optional[int]) -> List[str]:
    """Put the parts after the head, and go on in a new line, under the first part,
    where the next one would pass the edge of the terminal. No width, no limit."""
    seen = lambda s: len(re.sub("\033\\[[0-9;]*m", "", s))  # colours take no room
    lines, line = [], head + parts[0]
    for part in parts[1:]:
        if width and seen(line + between + part) > width:
            lines.append(line)
            line = " " * len(head) + part
        else:
            line += between + part
    return lines + [line]


def _host_block(a: HostAudit, on: bool, width: Optional[int] = None) -> List[str]:
    reset = _c("reset", on)
    gcolor = _GRADE_COLOR.get(a.grade, "dim")
    head = f"{_c('bold', on)}{a.host}:{a.port}{reset}   {_c(gcolor, on)}{_c('bold', on)}{a.grade}{reset}"
    lines = [head]

    if not a.reachable or a.error:
        words = "no TLS session" if a.reachable else "unreachable"
        lines.append(f"  {_c('red', on)}{words}{reset}  {a.error}")
        return lines

    if a.trusted:
        lines.append(f"  Trust        {_c('green', on)}trusted{reset}")
    else:
        lines += _fit("  Trust        ", [f"{_c('red', on)}not trusted{reset} "] + a.trust_reason.split(), " ", width)

    if a.cert:
        c = a.cert
        issuer = c.issuer_org or c.issuer_cn or "unknown issuer"
        about = [f"issued by {issuer}"]
        if c.days_to_expiry is not None:
            when = " ".join(c.not_after.replace(" GMT", "").split())
            days = _count(abs(c.days_to_expiry), "day")
            about = [f"issued by {issuer},", f"ended {days} ago" if c.days_to_expiry < 0 else f"ends in {days}", f"({when})"]
        lines += _fit("  Certificate  ", about, " ", width)
        if c.sans:
            shown = ", ".join(c.sans[:4]) + (" ..." if len(c.sans) > 4 else "")
            match = f"{_c('green', on)}matches host{reset}" if c.hostname_match else f"{_c('red', on)}does not match host{reset}"
            lines += _fit("               ", [f"covers {shown}", f"[{match}]"], "  ", width)
        if c.self_signed:
            lines.append(f"               {_c('yellow', on)}self signed{reset}")

    if a.protocols:
        lines += _fit("  Protocols    ", [_protocol_cell(p.name, p.status, on) for p in a.protocols], "   ", width)

    if a.negotiated_cipher:
        pfs = f"{_c('green', on)}forward secrecy{reset}" if a.forward_secrecy else f"{_c('red', on)}no forward secrecy{reset}"
        lines += _fit("  Cipher       ", [a.negotiated_version, a.negotiated_cipher, f"[{pfs}]"], "  ", width)

    if a.hsts is not None:
        lines.append(f"  HSTS         {a.hsts}")
    elif a.trusted:
        lines.append(f"  HSTS         {_c('dim', on)}{'not set' if a.http else 'not checked'}{reset}")

    if a.findings:
        lines.append(f"  {_c('bold', on)}Findings{reset}")
        for f in a.findings:
            sc = _SEV_COLOR.get(f.severity, "dim")
            lines.append(f"    {_c(sc, on)}{f.severity.upper():<8}{reset} {f.title}")
            lines += [f"{line[:13]}{_c('dim', on)}{line[13:]}{reset}" for line in _fit(" " * 13, f.remediation.split(), " ", width)]
    else:
        lines.append(f"  {_c('green', on)}Nothing found{reset}")
    return lines


def format_text(audits: List[HostAudit], use_color: bool = False, width: Optional[int] = None) -> str:
    on = use_color
    blocks = []
    for a in audits:
        blocks.append("\n".join(_host_block(a, on, width)))
    body = "\n\n".join(blocks)

    counts = {}
    for a in audits:
        counts[a.grade] = counts.get(a.grade, 0) + 1
    order = ["A+", "A", "B", "C", "F", "ERR"]
    parts = [f"{counts[g]} {g}" for g in order if counts.get(g)]
    summary = f"{_c('bold', on)}{_count(len(audits), 'host')}{_c('reset', on)}: " + ", ".join(parts) if parts else ""
    return body + "\n\n" + summary if summary else body


def format_json(audits: List[HostAudit], version: str) -> str:
    payload = {
        "tool": "tlsguard",
        "version": version,
        "hosts": [a.to_dict() for a in audits],
    }
    return json.dumps(payload, indent=2)
