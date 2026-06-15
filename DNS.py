#!/usr/bin/env python3
"""
DNS Zone Transfer Vulnerability Checker
========================================
Author  : Security Engineer
Purpose : Identifies domains vulnerable to DNS Zone Transfer (AXFR) attacks
Usage   :
    Single domain   -> python dns_zone_transfer_checker.py -d example.com
    File of domains -> python dns_zone_transfer_checker.py -f domains.txt
    Save results    -> python dns_zone_transfer_checker.py -f domains.txt -o results.txt
    Verbose mode    -> python dns_zone_transfer_checker.py -d example.com -v

NOTE: Requires outbound TCP port 53. Run on your local machine or VPS.
      Only test domains you own or have explicit written authorization to test.
"""

import argparse
import sys
import os
import socket
from datetime import datetime

try:
    import dns.resolver
    import dns.zone
    import dns.query
    import dns.exception
    import dns.rdatatype
except ImportError:
    print("[!] Required library 'dnspython' is not installed.")
    print("    Install it with: pip install dnspython")
    sys.exit(1)


# ─────────────────────────────────────────────────────────────────
# ANSI Colour helpers (auto-disabled when not a TTY or on Windows)
# ─────────────────────────────────────────────────────────────────
USE_COLOUR = sys.stdout.isatty() and os.name != "nt"

def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if USE_COLOUR else text

def red(t):    return _c("91", t)
def green(t):  return _c("92", t)
def yellow(t): return _c("93", t)
def cyan(t):   return _c("96", t)
def bold(t):   return _c("1",  t)
def dim(t):    return _c("2",  t)


# ─────────────────────────────────────────────────────────────────
# Step 1 — Resolve NS records
# ─────────────────────────────────────────────────────────────────

def get_nameservers(domain: str) -> list:
    """
    Query NS records for the given domain.
    Returns a list of nameserver hostname strings, empty list on failure.
    """
    try:
        answers = dns.resolver.resolve(domain, "NS")
        return [str(rdata.target).rstrip(".") for rdata in answers]
    except dns.resolver.NXDOMAIN:
        print(red(f"    [!] Domain does not exist: {domain}"))
    except dns.resolver.NoAnswer:
        print(yellow(f"    [!] No NS records returned for: {domain}"))
    except dns.resolver.NoNameservers:
        print(red(f"    [!] No reachable nameservers for: {domain}"))
    except dns.exception.Timeout:
        print(red(f"    [!] Timeout resolving NS records for: {domain}"))
    except dns.exception.DNSException as exc:
        print(red(f"    [!] DNS error for {domain}: {exc}"))
    return []


# ─────────────────────────────────────────────────────────────────
# Step 2 — Resolve NS hostname → IP (needed for xfr)
# ─────────────────────────────────────────────────────────────────

def resolve_ns_ip(ns_hostname: str) -> str:
    """Resolve a nameserver hostname to its IPv4 address."""
    try:
        answers = dns.resolver.resolve(ns_hostname, "A")
        return str(answers[0])
    except Exception:
        # Fallback to system resolver
        try:
            return socket.gethostbyname(ns_hostname)
        except Exception:
            return None


# ─────────────────────────────────────────────────────────────────
# Step 3 — Attempt AXFR zone transfer
# ─────────────────────────────────────────────────────────────────

def attempt_zone_transfer(domain: str, ns_hostname: str) -> tuple:
    """
    Attempt an AXFR zone transfer for *domain* against *ns_hostname*.

    Returns:
        (vulnerable: bool, status_message: str, records: list[str])
    """
    records = []

    # Resolve NS hostname → IP first
    ns_ip = resolve_ns_ip(ns_hostname)
    if not ns_ip:
        return False, f"Could not resolve IP for nameserver: {ns_hostname}", []

    try:
        # dns.query.xfr connects via TCP to port 53 on ns_ip
        xfr_gen = dns.query.xfr(ns_ip, domain, timeout=10, lifetime=30)
        zone = dns.zone.from_xfr(xfr_gen)

        # Parse all records from the transferred zone
        for name, node in zone.nodes.items():
            for rdataset in node.rdatasets:
                rdtype_name = dns.rdatatype.to_text(rdataset.rdtype)
                for rdata in rdataset:
                    fqdn = f"{name}.{domain}" if str(name) != "@" else domain
                    records.append(
                        f"{fqdn:<45} {rdataset.ttl:<8} IN  {rdtype_name:<10} {rdata}"
                    )

        msg = f"Zone transfer SUCCEEDED — {len(records)} record(s) retrieved"
        return True, msg, records

    # ── Explicit refusals / protocol errors ──────────────────────
    except dns.xfr.TransferError as exc:
        return False, f"Transfer refused by server: {exc}", []
    except dns.exception.FormError:
        return False, "Malformed response / transfer not permitted", []

    # ── Network-level failures ───────────────────────────────────
    except ConnectionRefusedError:
        return False, f"Connection refused on {ns_ip}:53 (TCP blocked)", []
    except socket.timeout:
        return False, f"Connection timed out ({ns_ip})", []
    except TimeoutError:
        return False, f"Connection timed out ({ns_ip})", []
    except EOFError:
        return False, "Server closed connection (transfer denied)", []
    except OSError as exc:
        return False, f"Network error ({ns_ip}): {exc}", []

    # ── dnspython-level catch-all ────────────────────────────────
    except dns.exception.Timeout:
        return False, f"DNS query timed out ({ns_ip})", []
    except dns.exception.DNSException as exc:
        return False, f"DNS error: {exc}", []

    except Exception as exc:
        return False, f"Unexpected error: {type(exc).__name__}: {exc}", []


# ─────────────────────────────────────────────────────────────────
# Step 4 — Full domain check (NS discovery + AXFR per NS)
# ─────────────────────────────────────────────────────────────────

def check_domain(domain: str, verbose: bool = False) -> dict:
    """
    Full vulnerability check for a single domain.
    Returns a result dict.
    """
    domain = domain.strip().lower()
    result = {
        "domain": domain,
        "nameservers": [],
        "vulnerable": False,
        "details": [],
        "leaked_records": [],
    }

    print(bold(f"\n[*] Target : {cyan(domain)}"))
    print("─" * 65)

    # ── 1. Get NS records ────────────────────────────────────────
    nameservers = get_nameservers(domain)
    if not nameservers:
        print(yellow("    [~] Skipping — no nameservers found.\n"))
        return result

    result["nameservers"] = nameservers
    print(f"    [+] Nameservers found ({len(nameservers)}):")
    for ns in nameservers:
        ns_ip = resolve_ns_ip(ns)
        ip_str = f"  →  {ns_ip}" if ns_ip else "  →  (unresolved)"
        print(f"        {cyan(ns)}{dim(ip_str)}")
    print()

    # ── 2. Attempt AXFR on each NS ───────────────────────────────
    for ns in nameservers:
        print(f"    [>] Attempting AXFR via {cyan(ns)} ...", end=" ", flush=True)
        vulnerable, message, records = attempt_zone_transfer(domain, ns)

        ns_detail = {"ns": ns, "vulnerable": vulnerable, "message": message}
        result["details"].append(ns_detail)

        if vulnerable:
            result["vulnerable"] = True
            result["leaked_records"].extend(records)
            print(red("VULNERABLE"))
            print(red(f"        └─ {message}"))

            if records:
                if verbose:
                    print(yellow(f"\n        Leaked records (all {len(records)}):"))
                    for rec in records:
                        print(f"          {rec}")
                else:
                    print(yellow(f"\n        Sample records (first 10 of {len(records)}):"))
                    for rec in records[:10]:
                        print(f"          {rec}")
                    if len(records) > 10:
                        print(dim(f"          ... and {len(records) - 10} more. Use -v to see all."))
            print()
        else:
            print(green("SAFE"))
            print(green(f"        └─ {message}"))

    # ── 3. Final verdict ─────────────────────────────────────────
    print()
    if result["vulnerable"]:
        print(red(bold(f"  ⚠  VERDICT  :  {domain}  →  VULNERABLE TO ZONE TRANSFER")))
    else:
        print(green(bold(f"  ✔  VERDICT  :  {domain}  →  NOT VULNERABLE")))

    return result


# ─────────────────────────────────────────────────────────────────
# Helpers — file loading, summary, report
# ─────────────────────────────────────────────────────────────────

def load_domains_from_file(filepath: str) -> list:
    """Read domain names from a file, one per line. Skips blanks and # comments."""
    if not os.path.isfile(filepath):
        print(red(f"[!] File not found: {filepath}"))
        sys.exit(1)

    domains = []
    with open(filepath, "r") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                domains.append(line)

    if not domains:
        print(yellow(f"[!] No domains found in file: {filepath}"))
        sys.exit(1)

    return domains


def print_summary(results: list) -> None:
    """Print a formatted summary table."""
    total       = len(results)
    vuln_list   = [r for r in results if r["vulnerable"]]
    safe_list   = [r for r in results if not r["vulnerable"] and r["nameservers"]]
    skip_list   = [r for r in results if not r["nameservers"]]

    print("\n" + "=" * 65)
    print(bold("  SCAN SUMMARY"))
    print("=" * 65)
    print(f"  Domains checked   : {total}")
    print(red(  f"  Vulnerable        : {len(vuln_list)}"))
    print(green(f"  Not vulnerable    : {len(safe_list)}"))
    print(yellow(f"  Skipped (no NS)   : {len(skip_list)}"))

    if vuln_list:
        print(red(bold("\n  VULNERABLE DOMAINS:")))
        for r in vuln_list:
            affected_ns = ", ".join(d["ns"] for d in r["details"] if d["vulnerable"])
            print(red(f"    ⚠  {r['domain']}"))
            print(dim(f"       Via NS: {affected_ns}"))
            print(dim(f"       Records leaked: {len(r['leaked_records'])}"))

    if skip_list:
        print(yellow(bold("\n  SKIPPED DOMAINS (no NS records resolved):")))
        for r in skip_list:
            print(yellow(f"    ~  {r['domain']}"))

    print("=" * 65 + "\n")


def save_results(results: list, output_file: str) -> None:
    """Write full results to a plain-text report file."""
    with open(output_file, "w") as fh:
        fh.write("DNS Zone Transfer Vulnerability Report\n")
        fh.write(f"Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        fh.write("=" * 65 + "\n\n")

        for r in results:
            fh.write(f"Domain    : {r['domain']}\n")
            fh.write(f"Verdict   : {'VULNERABLE' if r['vulnerable'] else 'NOT VULNERABLE'}\n")
            fh.write(f"NS Servers: {', '.join(r['nameservers']) if r['nameservers'] else 'N/A'}\n")

            for d in r["details"]:
                status = "VULNERABLE" if d["vulnerable"] else "SAFE"
                fh.write(f"  [{status:<10}] {d['ns']} — {d['message']}\n")

            if r["leaked_records"]:
                fh.write(f"\n  Leaked Records ({len(r['leaked_records'])}):\n")
                for rec in r["leaked_records"]:
                    fh.write(f"    {rec}\n")

            fh.write("\n" + "-" * 65 + "\n\n")

    print(green(f"[+] Full report saved → {output_file}"))


# ─────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dns_zone_transfer_checker",
        description="DNS Zone Transfer (AXFR) Vulnerability Checker",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python dns_zone_transfer_checker.py -d zonetransfer.me
  python dns_zone_transfer_checker.py -d zonetransfer.me -v
  python dns_zone_transfer_checker.py -f targets.txt
  python dns_zone_transfer_checker.py -f targets.txt -o report.txt -v
        """,
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-d", "--domain", metavar="DOMAIN",
                       help="Single domain to test (e.g. zonetransfer.me)")
    group.add_argument("-f", "--file",   metavar="FILE",
                       help="File containing one domain per line")
    parser.add_argument("-o", "--output", metavar="FILE", default=None,
                        help="Save full results to a text report file")
    parser.add_argument("-v", "--verbose", action="store_true", default=False,
                        help="Print ALL leaked records (default: first 10 only)")
    return parser


def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()

    print(bold(cyan("""
╔══════════════════════════════════════════════════════════════╗
║        DNS Zone Transfer (AXFR) Vulnerability Checker        ║
║        For authorized penetration testing only               ║
╚══════════════════════════════════════════════════════════════╝""")))

    # Build domain list
    if args.domain:
        domains = [args.domain]
    else:
        domains = load_domains_from_file(args.file)
        print(f"\n[*] Loaded {len(domains)} domain(s) from: {args.file}")

    # Run checks
    results = []
    for domain in domains:
        result = check_domain(domain, verbose=args.verbose)
        results.append(result)

    # Summary
    print_summary(results)

    # Optional file report
    if args.output:
        save_results(results, args.output)


if __name__ == "__main__":
    main()
