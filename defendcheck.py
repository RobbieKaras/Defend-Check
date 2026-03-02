#!/usr/bin/env python3
"""
defendcheck.py - Tier-1 blue team starter suite (Linux) + Baseline Compare

Features:
- System info (OS, kernel, uptime)
- Firewall status (ufw / firewalld, plus fallback)
- Users/privilege checks (UID 0, sudo/wheel members, empty-password users if root)
- Listening ports & processes (ss -tulpen)
- Auth log triage (failed logins, ssh failures, sudo usage, useradd)
- Terminal summary + JSON report
- Baseline compare mode (see what's changed since last run)

Usage examples:
  python3 defendcheck.py --summary --json report.json
  sudo python3 defendcheck.py --summary --json report.json --since 24h

  # Create baseline (known good)
  sudo python3 defendcheck.py --summary --save-baseline baseline.json

  # Compare against baseline
  sudo python3 defendcheck.py --summary --baseline baseline.json --json report.json
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import os
import platform
import re
import shutil
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ----------------------------
# Utilities
# ----------------------------

def now_iso_local() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")

def run_cmd(cmd: List[str], timeout: int = 10) -> Tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
    except FileNotFoundError:
        return 127, "", f"not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as e:
        return 1, "", f"error: {e}"

def read_text(path: Path, max_bytes: int = 2_000_000) -> str:
    with path.open("r", errors="replace") as f:
        return f.read(max_bytes)

def can_read(path: Path) -> bool:
    try:
        return path.exists() and os.access(path, os.R_OK)
    except Exception:
        return False

def clamp(n: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, n))

@dataclass
class CheckResult:
    status: str  # OK/WARN/FAIL/SKIPPED
    findings: List[str]
    evidence: Dict[str, Any]
    recommendations: List[str]

def ok(findings=None, evidence=None, recs=None) -> CheckResult:
    return CheckResult("OK", findings or [], evidence or {}, recs or [])

def warn(findings=None, evidence=None, recs=None) -> CheckResult:
    return CheckResult("WARN", findings or [], evidence or {}, recs or [])

def fail(findings=None, evidence=None, recs=None) -> CheckResult:
    return CheckResult("FAIL", findings or [], evidence or {}, recs or [])

def skipped(reason: str, evidence=None) -> CheckResult:
    return CheckResult("SKIPPED", [reason], evidence or {}, [])

def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


# ----------------------------
# Checks
# ----------------------------

def check_system_info() -> CheckResult:
    findings: List[str] = []
    evidence: Dict[str, Any] = {}

    hostname = socket.gethostname()
    evidence["hostname"] = hostname

    os_release = {}
    os_release_path = Path("/etc/os-release")
    if os_release_path.exists():
        txt = read_text(os_release_path)
        for line in txt.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                os_release[k.strip()] = v.strip().strip('"')
    evidence["os_release"] = os_release

    evidence["kernel"] = platform.release()
    evidence["machine"] = platform.machine()
    evidence["python"] = platform.python_version()

    uptime_seconds = None
    proc_uptime = Path("/proc/uptime")
    if proc_uptime.exists():
        try:
            uptime_seconds = float(read_text(proc_uptime).split()[0])
        except Exception:
            uptime_seconds = None
    evidence["uptime_seconds"] = uptime_seconds

    if os_release.get("PRETTY_NAME"):
        findings.append(f"OS: {os_release['PRETTY_NAME']}")
    else:
        findings.append(f"OS: {platform.system()} {platform.version()}")

    findings.append(f"Kernel: {evidence['kernel']}")
    if uptime_seconds is not None:
        hours = int(uptime_seconds // 3600)
        findings.append(f"Uptime: ~{hours} hours")

    return ok(findings=findings, evidence=evidence)


def check_firewall() -> CheckResult:
    evidence: Dict[str, Any] = {}
    findings: List[str] = []
    recs: List[str] = []

    ufw_path = shutil.which("ufw")
    firewall_cmd = shutil.which("firewall-cmd")

    if ufw_path:
        rc, out, err = run_cmd(["ufw", "status"], timeout=10)
        evidence["ufw_rc"] = rc
        evidence["ufw_out"] = out
        evidence["ufw_err"] = err

        m = re.search(r"Status:\s+(active|inactive)", out, re.IGNORECASE)
        if m:
            status = m.group(1).lower()
            evidence["firewall_product"] = "ufw"
            evidence["firewall_state"] = status
            findings.append(f"ufw status: {status}")
            if status != "active":
                recs.append("Enable the firewall: sudo ufw enable")
                recs.append("Allow only necessary inbound ports (e.g., SSH) and keep defaults restrictive.")
                return warn(findings=findings, evidence=evidence, recs=recs)
            return ok(findings=findings, evidence=evidence)

        findings.append("ufw detected, but status could not be parsed.")
        recs.append("Check firewall manually: sudo ufw status verbose")
        return warn(findings=findings, evidence=evidence, recs=recs)

    if firewall_cmd:
        rc_state, out_state, err_state = run_cmd(["firewall-cmd", "--state"], timeout=10)
        evidence["firewalld_state_rc"] = rc_state
        evidence["firewalld_state_out"] = out_state
        evidence["firewalld_state_err"] = err_state

        evidence["firewall_product"] = "firewalld"
        if rc_state == 0:
            state = out_state.strip().lower()
            evidence["firewall_state"] = state
            findings.append(f"firewalld state: {out_state}")
            if state != "running":
                recs.append("Enable firewalld: sudo systemctl enable --now firewalld")
                return warn(findings=findings, evidence=evidence, recs=recs)
            return ok(findings=findings, evidence=evidence)

        evidence["firewall_state"] = "unknown"
        findings.append("firewall-cmd detected, but firewalld may not be running.")
        recs.append("Start/enable firewalld: sudo systemctl enable --now firewalld")
        return warn(findings=findings, evidence=evidence, recs=recs)

    # Fallback: nft/iptables presence
    nft = shutil.which("nft")
    iptables = shutil.which("iptables")

    if nft:
        rc, out, err = run_cmd(["nft", "list", "ruleset"], timeout=10)
        evidence["nft_rc"] = rc
        evidence["nft_err"] = err
        evidence["nft_ruleset_snip"] = out[:2000]
        if rc == 0 and out.strip():
            evidence["firewall_product"] = "nftables"
            evidence["firewall_state"] = "rules_present"
            findings.append("nftables ruleset present (cannot confirm strict inbound policy reliably).")
            recs.append("Verify default drop policies for inbound traffic if you rely on host firewalling.")
            return warn(findings=findings, evidence=evidence, recs=recs)

    if iptables:
        rc, out, err = run_cmd(["iptables", "-S"], timeout=10)
        evidence["iptables_rc"] = rc
        evidence["iptables_err"] = err
        evidence["iptables_rules_snip"] = out[:2000]
        if rc == 0 and out.strip():
            evidence["firewall_product"] = "iptables"
            evidence["firewall_state"] = "rules_present"
            findings.append("iptables rules present (cannot confirm strict inbound policy reliably).")
            recs.append("Verify inbound filtering and default policies: iptables -L -n -v")
            return warn(findings=findings, evidence=evidence, recs=recs)

    evidence["firewall_product"] = "unknown"
    evidence["firewall_state"] = "unknown"
    findings.append("No ufw/firewalld detected. Host firewall status unknown.")
    recs.append("Install and enable a host firewall (ufw or firewalld) and restrict inbound ports.")
    return warn(findings=findings, evidence=evidence, recs=recs)


def parse_group_file() -> Dict[str, List[str]]:
    groups: Dict[str, List[str]] = {}
    p = Path("/etc/group")
    if not can_read(p):
        return groups
    txt = read_text(p)
    for line in txt.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) >= 4:
            name = parts[0]
            members = [m for m in parts[3].split(",") if m]
            groups[name] = members
    return groups

def parse_passwd_uid0_users() -> List[str]:
    p = Path("/etc/passwd")
    if not can_read(p):
        return []
    out = []
    for line in read_text(p).splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) >= 3:
            user = parts[0]
            try:
                uid = int(parts[2])
            except Exception:
                continue
            if uid == 0:
                out.append(user)
    return out

def check_users_privileges() -> CheckResult:
    evidence: Dict[str, Any] = {}
    findings: List[str] = []
    recs: List[str] = []

    uid0 = parse_passwd_uid0_users()
    evidence["uid0_users"] = uid0
    if uid0:
        findings.append(f"UID 0 users: {', '.join(uid0)}")
        if uid0 != ["root"]:
            recs.append("Investigate any non-root UID 0 accounts; remove if not required.")
            return warn(findings=findings, evidence=evidence, recs=recs)

    groups = parse_group_file()
    sudo_members = groups.get("sudo", [])
    wheel_members = groups.get("wheel", [])
    evidence["sudo_group_members"] = sorted(set(sudo_members))
    evidence["wheel_group_members"] = sorted(set(wheel_members))

    if sudo_members:
        findings.append(f"sudo group members: {', '.join(sorted(set(sudo_members)))}")
    if wheel_members:
        findings.append(f"wheel group members: {', '.join(sorted(set(wheel_members)))}")

    if not sudo_members and not wheel_members:
        findings.append("No sudo/wheel group members found (or groups not present).")

    shadow = Path("/etc/shadow")
    if not can_read(shadow):
        evidence["shadow_readable"] = False
        findings.append("Password checks: SKIPPED (need sudo to read /etc/shadow).")
        return ok(findings=findings, evidence=evidence)

    evidence["shadow_readable"] = True
    empty_pw_users: List[str] = []
    try:
        for line in read_text(shadow).splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) >= 2:
                user = parts[0]
                pw_field = parts[1]
                if pw_field == "":
                    empty_pw_users.append(user)
    except Exception as e:
        return warn(
            findings=["Could not parse /etc/shadow for password hygiene."],
            evidence={"error": str(e)},
            recs=["Run with sudo and ensure /etc/shadow is readable for checks."]
        )

    evidence["empty_password_users"] = empty_pw_users
    if empty_pw_users:
        findings.append(f"Users with EMPTY password field: {', '.join(empty_pw_users)}")
        recs.append("Lock or set strong passwords for these accounts immediately.")
        return fail(findings=findings, evidence=evidence, recs=recs)

    findings.append("No empty-password users detected (shadow readable).")
    return ok(findings=findings, evidence=evidence)


def extract_listening_signature(ss_output: str) -> List[Dict[str, str]]:
    """
    Turn `ss -tulpen` output into a stable-ish signature list:
    [{proto, local, port, process}, ...]
    Not perfect parsing, but good enough for "what changed" diffs.
    """
    sig: List[Dict[str, str]] = []
    lines = ss_output.splitlines()
    if not lines:
        return sig

    # Skip header line
    for line in lines[1:]:
        if not line.strip():
            continue
        # split loosely (ss output is column-ish but varies)
        parts = re.split(r"\s+", line.strip())
        if len(parts) < 5:
            continue
        proto = parts[0]
        # Usually local address:port appears around index 4, but can vary. We'll search token that contains ":" and isn't "users:"
        local_token = None
        for tok in parts:
            if ":" in tok and "users:" not in tok and "timer:" not in tok:
                local_token = tok
                break
        if not local_token:
            continue

        # Port = after last ":" (works for IPv4, wildcard, and many IPv6 bracket formats)
        port = local_token.split(":")[-1].strip("[]")

        # Process info often appears at end like users:(("sshd",pid=123,fd=3))
        proc = ""
        m = re.search(r'users:\(\("([^"]+)"', line)
        if m:
            proc = m.group(1)

        sig.append({"proto": proto, "local": local_token, "port": port, "process": proc})

    # Deduplicate
    uniq = []
    seen = set()
    for item in sig:
        key = (item["proto"], item["local"], item["port"], item["process"])
        if key not in seen:
            seen.add(key)
            uniq.append(item)
    return uniq

def check_listening_ports() -> CheckResult:
    evidence: Dict[str, Any] = {}
    findings: List[str] = []
    recs: List[str] = []

    ss = shutil.which("ss")
    if not ss:
        return skipped("Listening ports: SKIPPED (ss not installed).")

    rc, out, err = run_cmd(["ss", "-tulpen"], timeout=10)
    evidence["ss_rc"] = rc
    evidence["ss_err"] = err

    if rc != 0:
        findings.append("Could not run 'ss -tulpen' successfully.")
        recs.append("Try running with sudo for full port->process mapping.")
        return warn(findings=findings, evidence=evidence, recs=recs)

    lines = out.splitlines()
    evidence["ss_output_snip"] = "\n".join(lines[:80])

    signature = extract_listening_signature(out)
    evidence["listening_signature"] = signature

    # basic count
    findings.append(f"Listening entries found: {len(signature)}")

    risky_ports = {"22": "SSH", "23": "Telnet", "3389": "RDP", "3306": "MySQL", "5432": "PostgreSQL", "6379": "Redis"}
    exposed = []
    for item in signature:
        for port, name in risky_ports.items():
            if item.get("port") == port:
                local = item.get("local", "")
                # exposed on all interfaces heuristics
                if "0.0.0.0" in local or "[::]" in local or "*:" in local:
                    exposed.append(f"{name} on port {port} appears exposed on all interfaces")
    if exposed:
        findings.extend(exposed)
        recs.append("Restrict services to localhost or trusted networks; close ports not required.")
        recs.append("Confirm firewall rules match intended exposure.")
        return warn(findings=findings, evidence=evidence, recs=recs)

    return ok(findings=findings, evidence=evidence, recs=recs)


def find_auth_logs() -> List[Path]:
    candidates = [
        Path("/var/log/auth.log"),
        Path("/var/log/secure"),
    ]
    existing = [p for p in candidates if p.exists()]
    rotated = []
    for base in existing:
        for pat in [str(base) + ".*", str(base) + ".*.gz", str(base) + ".gz"]:
            rotated.extend(sorted(Path(base.parent).glob(Path(pat).name)))
    all_logs = []
    for p in existing + rotated:
        if p not in all_logs and p.exists():
            all_logs.append(p)
    return all_logs[:8]

def iter_log_lines(paths: List[Path], max_lines: int = 200_000) -> Tuple[List[str], List[str]]:
    lines: List[str] = []
    notes: List[str] = []
    for p in paths:
        if len(lines) >= max_lines:
            notes.append("Log read limit reached; truncated.")
            break
        if not os.access(p, os.R_OK):
            notes.append(f"SKIPPED unreadable: {p}")
            continue

        try:
            if p.suffix == ".gz":
                with gzip.open(p, "rt", errors="replace") as f:
                    for line in f:
                        lines.append(line.rstrip("\n"))
                        if len(lines) >= max_lines:
                            notes.append("Log read limit reached; truncated.")
                            break
            else:
                with p.open("r", errors="replace") as f:
                    for line in f:
                        lines.append(line.rstrip("\n"))
                        if len(lines) >= max_lines:
                            notes.append("Log read limit reached; truncated.")
                            break
        except Exception as e:
            notes.append(f"Error reading {p}: {e}")
    return lines, notes

def parse_since(s: str) -> dt.timedelta:
    s = s.strip().lower()
    m = re.fullmatch(r"(\d+)\s*([mhd])", s)
    if not m:
        raise ValueError("Invalid duration. Use formats like 60m, 24h, 7d.")
    n = int(m.group(1))
    unit = m.group(2)
    if unit == "m":
        return dt.timedelta(minutes=n)
    if unit == "h":
        return dt.timedelta(hours=n)
    return dt.timedelta(days=n)

MONTHS = {m: i for i, m in enumerate(["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"], start=1)}

def try_parse_syslog_timestamp(line: str, year: int) -> Optional[dt.datetime]:
    m = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+", line)
    if not m:
        return None
    mon = MONTHS.get(m.group(1))
    if not mon:
        return None
    day = int(m.group(2))
    hh, mm, ss = int(m.group(3)), int(m.group(4)), int(m.group(5))
    try:
        tz = dt.datetime.now().astimezone().tzinfo
        return dt.datetime(year, mon, day, hh, mm, ss, tzinfo=tz)
    except Exception:
        return None

def check_auth_logs(since: Optional[str]) -> CheckResult:
    evidence: Dict[str, Any] = {}
    findings: List[str] = []
    recs: List[str] = []

    paths = find_auth_logs()
    evidence["auth_log_paths"] = [str(p) for p in paths]
    if not paths:
        return skipped("Auth logs: SKIPPED (no /var/log/auth.log or /var/log/secure found).")

    lines, notes = iter_log_lines(paths)
    evidence["log_read_notes"] = notes
    evidence["lines_read"] = len(lines)

    if since:
        try:
            delta = parse_since(since)
        except ValueError as e:
            return warn(findings=[f"Invalid --since value: {e}"], evidence=evidence, recs=["Use 60m, 24h, 7d, etc."])
        cutoff = dt.datetime.now().astimezone() - delta
        year = dt.datetime.now().year

        filtered = []
        for line in lines:
            ts = try_parse_syslog_timestamp(line, year)
            if ts is None:
                filtered.append(line)
            else:
                if ts >= cutoff:
                    filtered.append(line)
        evidence["since"] = since
        evidence["cutoff"] = cutoff.isoformat(timespec="seconds")
        evidence["lines_after_since"] = len(filtered)
        lines = filtered

    failed_login = 0
    ssh_failed = 0
    invalid_user = 0
    sudo_uses = 0
    useradd_events = 0
    fail_by_ip: Dict[str, int] = {}

    ip_re = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")

    for line in lines:
        low = line.lower()

        if "failed password" in low:
            failed_login += 1
            if "sshd" in low:
                ssh_failed += 1
            ipm = ip_re.search(line)
            if ipm:
                ip = ipm.group(0)
                fail_by_ip[ip] = fail_by_ip.get(ip, 0) + 1

        if "invalid user" in low and "sshd" in low:
            invalid_user += 1
            ipm = ip_re.search(line)
            if ipm:
                ip = ipm.group(0)
                fail_by_ip[ip] = fail_by_ip.get(ip, 0) + 1

        if " sudo:" in low or "sudo[" in low:
            if "command=" in low or "session opened" in low or "session closed" in low:
                sudo_uses += 1

        if "useradd" in low or "new user:" in low:
            useradd_events += 1

    evidence["counts"] = {
        "failed_login": failed_login,
        "ssh_failed": ssh_failed,
        "invalid_user": invalid_user,
        "sudo_uses": sudo_uses,
        "useradd_events": useradd_events,
    }

    findings.append(f"Failed logins (all): {failed_login}")
    findings.append(f"SSH failed logins: {ssh_failed}")
    findings.append(f"Invalid SSH users: {invalid_user}")
    findings.append(f"Sudo-related log entries: {sudo_uses}")
    findings.append(f"User creation indicators: {useradd_events}")

    top_ips = sorted(fail_by_ip.items(), key=lambda kv: kv[1], reverse=True)[:5]
    if top_ips:
        evidence["top_fail_ips"] = top_ips
        findings.append("Top source IPs for failures: " + ", ".join([f"{ip}({cnt})" for ip, cnt in top_ips]))

    warn_hits = 0
    if failed_login >= 25:
        warn_hits += 1
        recs.append("High failed-login volume detected; consider blocking offending IPs and enforcing key-based SSH auth.")
    if top_ips and top_ips[0][1] >= 10:
        warn_hits += 1
        recs.append("Possible brute-force activity from top IP; check fail2ban or firewall rate-limits.")
    if useradd_events > 0:
        warn_hits += 1
        recs.append("User creation events detected; verify new accounts were expected.")
    if sudo_uses > 200:
        warn_hits += 1
        recs.append("High sudo activity; review for unusual commands and consider least privilege.")

    if warn_hits >= 2:
        return warn(findings=findings, evidence=evidence, recs=recs or ["Review auth logs for suspicious patterns."])
    return ok(findings=findings, evidence=evidence, recs=recs)


# ----------------------------
# Risk scoring, baseline compare, reporting
# ----------------------------

def score_from_checks(checks: Dict[str, CheckResult]) -> Dict[str, Any]:
    weights = {"OK": 0, "WARN": 10, "FAIL": 25, "SKIPPED": 5}
    total = 0
    for cr in checks.values():
        total += weights.get(cr.status, 10)
    score = clamp(total, 0, 100)

    if score <= 10:
        level = "LOW"
    elif score <= 30:
        level = "MEDIUM"
    elif score <= 60:
        level = "HIGH"
    else:
        level = "CRITICAL"

    return {"risk_score": score, "risk_level": level}

def check_to_dict(cr: CheckResult) -> Dict[str, Any]:
    return {
        "status": cr.status,
        "findings": cr.findings,
        "evidence": cr.evidence,
        "recommendations": cr.recommendations,
    }

def load_json(path: str) -> Dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))

def set_diff(a: List[Any], b: List[Any]) -> Dict[str, List[Any]]:
    sa = set(json.dumps(x, sort_keys=True) for x in a)
    sb = set(json.dumps(x, sort_keys=True) for x in b)
    added = [json.loads(x) for x in sorted(sb - sa)]
    removed = [json.loads(x) for x in sorted(sa - sb)]
    return {"added": added, "removed": removed}

def compare_reports(baseline: Dict[str, Any], current: Dict[str, Any]) -> Dict[str, Any]:
    """
    Produce a focused diff that is meaningful for defenders.
    """
    diff: Dict[str, Any] = {
        "baseline_timestamp": baseline.get("timestamp"),
        "current_timestamp": current.get("timestamp"),
        "changes": []
    }

    b_checks = baseline.get("checks", {})
    c_checks = current.get("checks", {})

    # 1) status changes per check
    for name in sorted(set(b_checks.keys()) | set(c_checks.keys())):
        b_status = (b_checks.get(name) or {}).get("status")
        c_status = (c_checks.get(name) or {}).get("status")
        if b_status != c_status:
            diff["changes"].append({
                "type": "status_change",
                "check": name,
                "from": b_status,
                "to": c_status
            })

    # 2) firewall state changes (if present)
    try:
        b_fw = b_checks.get("firewall", {}).get("evidence", {})
        c_fw = c_checks.get("firewall", {}).get("evidence", {})
        b_state = (b_fw.get("firewall_product"), b_fw.get("firewall_state"))
        c_state = (c_fw.get("firewall_product"), c_fw.get("firewall_state"))
        if b_state != c_state:
            diff["changes"].append({
                "type": "firewall_state_change",
                "from": {"product": b_state[0], "state": b_state[1]},
                "to": {"product": c_state[0], "state": c_state[1]},
            })
    except Exception:
        pass

    # 3) privileged users changes
    try:
        b_u = b_checks.get("users_privileges", {}).get("evidence", {})
        c_u = c_checks.get("users_privileges", {}).get("evidence", {})

        for key in ["uid0_users", "sudo_group_members", "wheel_group_members", "empty_password_users"]:
            b_list = b_u.get(key, []) or []
            c_list = c_u.get(key, []) or []
            if sorted(b_list) != sorted(c_list):
                diff["changes"].append({
                    "type": "list_change",
                    "area": "users_privileges",
                    "field": key,
                    "from": sorted(b_list),
                    "to": sorted(c_list),
                })
    except Exception:
        pass

    # 4) listening ports changes (signature)
    try:
        b_lp = b_checks.get("listening_ports", {}).get("evidence", {}).get("listening_signature", []) or []
        c_lp = c_checks.get("listening_ports", {}).get("evidence", {}).get("listening_signature", []) or []
        sdiff = set_diff(b_lp, c_lp)
        if sdiff["added"] or sdiff["removed"]:
            diff["changes"].append({
                "type": "listening_ports_change",
                "added": sdiff["added"],
                "removed": sdiff["removed"],
            })
    except Exception:
        pass

    # 5) auth log counts changes
    try:
        b_cnt = b_checks.get("auth_log_triage", {}).get("evidence", {}).get("counts", {}) or {}
        c_cnt = c_checks.get("auth_log_triage", {}).get("evidence", {}).get("counts", {}) or {}
        # only show differences
        keys = sorted(set(b_cnt.keys()) | set(c_cnt.keys()))
        changed = {}
        for k in keys:
            if b_cnt.get(k) != c_cnt.get(k):
                changed[k] = {"from": b_cnt.get(k, 0), "to": c_cnt.get(k, 0)}
        if changed:
            diff["changes"].append({"type": "auth_counts_change", "changed": changed})
    except Exception:
        pass

    # 6) risk change
    b_risk = baseline.get("risk", {})
    c_risk = current.get("risk", {})
    if b_risk.get("risk_score") != c_risk.get("risk_score") or b_risk.get("risk_level") != c_risk.get("risk_level"):
        diff["changes"].append({
            "type": "risk_change",
            "from": b_risk,
            "to": c_risk
        })

    return diff

def print_summary(report: Dict[str, Any]) -> None:
    print("\n=== DefendCheck Summary ===")
    print(f"Host: {report.get('host')}")
    print(f"Time: {report.get('timestamp')}")
    print(f"Root: {report.get('is_root')}")
    print(f"Risk: {report.get('risk', {}).get('risk_level')} (score {report.get('risk', {}).get('risk_score')}/100)")
    print("")

    checks = report.get("checks", {})
    for name, cr in checks.items():
        status = cr.get("status")
        print(f"[{status:<7}] {name}")
        for f in cr.get("findings", [])[:6]:
            print(f"  - {f}")
        recs = cr.get("recommendations", [])
        if recs:
            print("  Recommendations:")
            for r in recs[:4]:
                print(f"    * {r}")
        print("")

def print_baseline_diff(diff: Dict[str, Any]) -> None:
    print("\n=== Baseline Compare ===")
    print(f"Baseline: {diff.get('baseline_timestamp')}")
    print(f"Current : {diff.get('current_timestamp')}")
    changes = diff.get("changes", [])

    if not changes:
        print("No changes detected in tracked fields.")
        return

    for ch in changes:
        t = ch.get("type")
        if t == "status_change":
            print(f"- STATUS: {ch.get('check')} {ch.get('from')} -> {ch.get('to')}")
        elif t == "firewall_state_change":
            f = ch.get("from", {})
            to = ch.get("to", {})
            print(f"- FIREWALL: {f.get('product')}({f.get('state')}) -> {to.get('product')}({to.get('state')})")
        elif t == "list_change":
            print(f"- USERS: {ch.get('field')} changed")
            print(f"  from: {ch.get('from')}")
            print(f"  to  : {ch.get('to')}")
        elif t == "listening_ports_change":
            added = ch.get("added", [])
            removed = ch.get("removed", [])
            print(f"- PORTS: listening services changed")
            if added:
                print("  added:")
                for a in added[:20]:
                    print(f"    + {a}")
            if removed:
                print("  removed:")
                for r in removed[:20]:
                    print(f"    - {r}")
        elif t == "auth_counts_change":
            print("- LOGS: auth-related counts changed")
            for k, v in ch.get("changed", {}).items():
                print(f"  {k}: {v.get('from')} -> {v.get('to')}")
        elif t == "risk_change":
            print(f"- RISK: {ch.get('from')} -> {ch.get('to')}")
        else:
            print(f"- CHANGE: {ch}")


# ----------------------------
# Main
# ----------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="Tier-1 defensive audit script (Linux) with baseline compare.")
    ap.add_argument("--json", dest="json_path", default=None, help="Write full JSON report to this path.")
    ap.add_argument("--summary", action="store_true", help="Print a human-readable summary.")
    ap.add_argument("--since", default=None, help="Only focus log triage on recent window: 60m, 24h, 7d (best-effort).")

    ap.add_argument("--save-baseline", default=None, help="Save this run's report as a baseline JSON.")
    ap.add_argument("--baseline", default=None, help="Compare this run against a baseline JSON.")

    args = ap.parse_args()

    checks: Dict[str, CheckResult] = {}
    checks["system_info"] = check_system_info()
    checks["firewall"] = check_firewall()
    checks["users_privileges"] = check_users_privileges()
    checks["listening_ports"] = check_listening_ports()
    checks["auth_log_triage"] = check_auth_logs(args.since)

    report: Dict[str, Any] = {
        "tool": "defendcheck",
        "version": "1.1",
        "timestamp": now_iso_local(),
        "host": socket.gethostname(),
        "is_root": is_root(),
        "checks": {name: check_to_dict(cr) for name, cr in checks.items()},
    }
    report["risk"] = score_from_checks(checks)

    # Baseline compare (optional)
    if args.baseline:
        try:
            baseline = load_json(args.baseline)
            diff = compare_reports(baseline, report)
            report["baseline_compare"] = diff
        except Exception as e:
            report["baseline_compare_error"] = str(e)

    # Save baseline (optional)
    if args.save_baseline:
        try:
            Path(args.save_baseline).write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(f"Baseline saved to: {args.save_baseline}")
        except Exception as e:
            print(f"Failed to save baseline to {args.save_baseline}: {e}")

    # Write JSON report (optional)
    if args.json_path:
        try:
            Path(args.json_path).write_text(json.dumps(report, indent=2), encoding="utf-8")
            print(f"JSON report written to: {args.json_path}")
        except Exception as e:
            print(f"Failed to write JSON report to {args.json_path}: {e}")

    # Print summary by default if requested or if no output file was set
    if args.summary or (not args.json_path and not args.save_baseline):
        print_summary(report)

    # Print diff if baseline compare happened
    if args.baseline and "baseline_compare" in report:
        print_baseline_diff(report["baseline_compare"])
    elif args.baseline and "baseline_compare_error" in report:
        print("\n=== Baseline Compare ===")
        print(f"Error comparing baseline: {report['baseline_compare_error']}")

    if any(cr.status == "FAIL" for cr in checks.values()):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
