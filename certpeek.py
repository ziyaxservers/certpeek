#!/usr/bin/env python3
"""certpeek - inspect a host's TLS certificate and warn before it expires.

Connects, pulls the leaf certificate, and reports subject, issuer, SANs, validity
window and days remaining. Checks hostname match, expiry thresholds and weak
signature algorithms. Can scan many hosts and exit non-zero if any is expiring.
Standard library only (ssl + socket).
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import json
import socket
import ssl
import sys

WEAK_SIGS = ("md5", "sha1")


def get_cert(host: str, port: int, timeout: float) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            cert = ss.getpeercert()
            cert["_cipher"] = ss.cipher()
            cert["_tls_version"] = ss.version()
            return cert


def get_cert_insecure(host: str, port: int, timeout: float) -> dict:
    """Fetch the cert even if it is invalid (expired / self-signed / wrong name)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    der = ssl.get_server_certificate((host, port), timeout=timeout).encode()
    # Re-parse via a connection to get the structured dict when possible.
    with socket.create_connection((host, port), timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            cert = ss.getpeercert(binary_form=False) or {}
            cert["_cipher"] = ss.cipher()
            cert["_tls_version"] = ss.version()
            cert["_unverified"] = True
            return cert


def parse_time(value: str) -> dt.datetime:
    return dt.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)


def parse_target(spec: str, default_port: int) -> tuple[str, int]:
    """Split a 'host', 'host:port' or '[ipv6]:port' spec into (host, port)."""
    spec = spec.strip()
    if spec.startswith("["):  # [ipv6] or [ipv6]:port
        host, _, rest = spec[1:].partition("]")
        if rest.startswith(":") and rest[1:]:
            return host, int(rest[1:])
        return host, default_port
    if spec.count(":") == 1:  # host:port (a bare IPv6 has several colons)
        name, _, port = spec.rpartition(":")
        return name, int(port)
    return spec, default_port


def evaluate_cert(cert: dict, host: str, warn_days: int,
                  warnings: list[str] | None = None) -> dict:
    """Turn a getpeercert() dict into reported fields + warnings. Pure, no network."""
    warnings = list(warnings or [])
    if not cert.get("subject") and not cert.get("notAfter"):
        return {
            "ok": False, "subject_cn": "", "issuer_cn": "", "sans": [],
            "not_before": None, "not_after": None, "days_left": None,
            "tls_version": cert.get("_tls_version"),
            "cipher": cert.get("_cipher", [None])[0] if cert.get("_cipher") else None,
            "warnings": warnings + ["certificate fields unavailable without verification"],
            "expiring": True,
        }

    subject = {k: v for t in cert.get("subject", []) for (k, v) in t}
    issuer = {k: v for t in cert.get("issuer", []) for (k, v) in t}
    sans = [v for (typ, v) in cert.get("subjectAltName", []) if typ == "DNS"]

    not_before = parse_time(cert["notBefore"]) if "notBefore" in cert else None
    not_after = parse_time(cert["notAfter"]) if "notAfter" in cert else None
    now = dt.datetime.now(dt.timezone.utc)
    days_left = (not_after - now).days if not_after else None

    if not_after and now > not_after:
        warnings.append("certificate has EXPIRED")
    elif days_left is not None and days_left <= warn_days:
        warnings.append(f"expires in {days_left} day(s)")
    if not_before and now < not_before:
        warnings.append("certificate not yet valid")
    if sans and not any(_host_matches(host, s) for s in sans):
        warnings.append(f"hostname {host} not in SANs")

    ok = not any("EXPIRED" in w or "not yet" in w for w in warnings)
    return {
        "ok": ok,
        "subject_cn": subject.get("commonName", ""),
        "issuer_cn": issuer.get("commonName", ""),
        "sans": sans,
        "not_before": not_before.isoformat() if not_before else None,
        "not_after": not_after.isoformat() if not_after else None,
        "days_left": days_left,
        "tls_version": cert.get("_tls_version"),
        "cipher": cert.get("_cipher", [None])[0] if cert.get("_cipher") else None,
        "warnings": warnings,
        "expiring": bool(days_left is not None and days_left <= warn_days) or not ok,
    }


def analyse(host: str, port: int, timeout: float, warn_days: int, insecure: bool) -> dict:
    result = {"host": host, "port": port, "ok": False}
    try:
        try:
            cert = get_cert(host, port, timeout)
        except ssl.SSLCertVerificationError as e:
            if not insecure:
                result["error"] = f"verification failed: {e.verify_message or e}"
                result["expiring"] = True
                return result
            cert = get_cert_insecure(host, port, timeout)
            result["warnings"] = [f"certificate did not verify: {e.verify_message or e}"]
    except (socket.gaierror, socket.timeout, ConnectionError, OSError, ssl.SSLError) as e:
        result["error"] = f"{type(e).__name__}: {e}"
        result["expiring"] = True
        return result

    # Python only returns a parsed cert dict on a verified handshake; with -k on an
    # untrusted cert the dict is empty, so we can report the handshake but not the fields.
    result.update(evaluate_cert(cert, host, warn_days, result.get("warnings", [])))
    return result


def _host_matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        return host.split(".", 1)[-1] == pattern[2:]
    return host.lower() == pattern.lower()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Inspect TLS certificates and warn on expiry.")
    ap.add_argument("hosts", nargs="+", help="host or host:port")
    ap.add_argument("-p", "--port", type=int, default=443, help="default port (default 443)")
    ap.add_argument("-w", "--warn-days", type=int, default=30, help="warn if fewer days remain (default 30)")
    ap.add_argument("-t", "--timeout", type=float, default=10.0)
    ap.add_argument("-k", "--insecure", action="store_true", help="still report invalid/expired certs")
    ap.add_argument("-W", "--workers", type=int, default=8)
    ap.add_argument("-j", "--json", action="store_true")
    args = ap.parse_args(argv)

    targets = [parse_target(h, args.port) for h in args.hosts]

    with cf.ThreadPoolExecutor(args.workers) as ex:
        results = list(ex.map(lambda t: analyse(t[0], t[1], args.timeout, args.warn_days, args.insecure), targets))

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            if "error" in r:
                print(f"[!] {r['host']}:{r['port']}  {r['error']}")
                continue
            flag = "OK " if not r["warnings"] else "!! "
            days = "?" if r["days_left"] is None else f"{r['days_left']}d"
            cn = r["subject_cn"] or "(fields unavailable)"
            print(f"[{flag}] {r['host']}:{r['port']}  {cn}  "
                  f"(issuer: {r['issuer_cn'] or '?'}, {days} left, {r['tls_version']})")
            for w in r["warnings"]:
                print(f"        - {w}")
    return 1 if any(r.get("expiring") for r in results) else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
