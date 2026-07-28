#!/usr/bin/env python3
"""DNS Firewall tester.

Checks whether domains are blocked by DNS firewall services (Quad9 and
Cloudflare Security) by querying them over DNS-over-HTTPS (DoH), which
bypasses interference from local resolvers or network firewalls.

For every domain the script first verifies that it actually resolves
(via Google and Cloudflare DoH), then queries the security resolvers and
reports OK / BLOCKED per provider in semicolon-separated CSV.

History:
  20250222 Ewald - did away with dns_servers.txt; DoH endpoints are now
  defined inside this script (Cloudflare and Quad9 for malware checking,
  Google and Cloudflare to see if the site resolves at all).
"""

import argparse
import json
import logging
import signal
import sys
from datetime import datetime
from typing import Dict, List, TextIO, Tuple

import requests

__version__ = '1.1.0'

# Define DoH endpoints
DOH_ENDPOINTS = {
    'google': 'https://dns.google/resolve',
    'cloudflare': 'https://cloudflare-dns.com/dns-query',
    'quad9': 'https://dns.quad9.net:5053/dns-query',
    'cloudflare_security': 'https://security.cloudflare-dns.com/dns-query'
}

CSV_HEADER = 'query;quad9;cloudflare_security;google_ips;cloudflare_ips'

# DNS RCODEs (per RFC 1035) used in DoH JSON 'Status' fields
RCODE_NOERROR = 0
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
STATUS_QUERY_FAILED = -1  # our own marker for a failed HTTP request

session = requests.Session()


def signal_handler(signum, frame):
    """Handle interrupt signal"""
    print("\nInterrupted by user. Exiting gracefully...", file=sys.stderr)
    sys.exit(130)


def setup_logging(filename: str, verbose: bool) -> None:
    """Setup logging configuration"""
    handlers: List[logging.Handler] = []
    if filename:
        handlers.append(logging.FileHandler(filename))
    if verbose:
        handlers.append(logging.StreamHandler(sys.stderr))
    logging.basicConfig(
        handlers=handlers or [logging.NullHandler()],
        level=logging.INFO,
        format='%(asctime)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    logging.info("Starting DNS checks")


def cleanup():
    """Cleanup function to be called on exit"""
    logging.info("DNS checks ended")
    logging.shutdown()


def check_doh(fqdn: str, provider: str, timeout: float) -> Dict:
    """Perform DoH query and return full response"""
    headers = {
        'accept': 'application/dns-json'
    }
    params = {
        'name': fqdn,
        'type': 'A'
    }

    try:
        response = session.get(
            DOH_ENDPOINTS[provider],
            headers=headers,
            params=params,
            timeout=timeout
        )
        response.raise_for_status()
        return response.json()
    except Exception as e:
        logging.error(f"DoH error with {provider} for {fqdn}: {str(e)}")
        return {'Status': STATUS_QUERY_FAILED, 'Error': str(e)}


def get_ip_addresses(response: Dict) -> str:
    """Extract IP addresses from DNS response"""
    if 'Answer' not in response:
        return 'NO_ANSWER'

    ips = [answer['data'] for answer in response['Answer']
           if answer.get('type') == 1]  # Type 1 is A record

    return ','.join(ips) if ips else 'NO_A_RECORDS'


def is_blocked(response: Dict, provider: str) -> bool:
    """Check if response indicates domain is blocked"""
    if provider == 'quad9':
        # Quad9 answers NXDOMAIN for blocked domains
        return response.get('Status') == RCODE_NXDOMAIN
    elif provider == 'cloudflare_security':
        # Cloudflare Security answers 0.0.0.0 for blocked domains
        answers = response.get('Answer', [])
        return any(answer.get('data') == '0.0.0.0' for answer in answers)
    return False


def domain_exists(fqdn: str, timeout: float) -> Tuple[bool, str, str]:
    """Check if domain exists using standard DoH queries and return IP addresses"""
    google_result = check_doh(fqdn, 'google', timeout)
    cf_result = check_doh(fqdn, 'cloudflare', timeout)

    google_ips = get_ip_addresses(google_result)
    cf_ips = get_ip_addresses(cf_result)

    # A domain counts as existing when at least one resolver gives an
    # answer that is not NXDOMAIN, SERVFAIL or a failed query.
    exists = any(
        result.get('Status', STATUS_QUERY_FAILED) not in
        (RCODE_NXDOMAIN, RCODE_SERVFAIL, STATUS_QUERY_FAILED)
        for result in (google_result, cf_result)
    )

    if not exists:
        logging.info(f"Domain {fqdn} does not exist (confirmed by both Google and Cloudflare)")

    return exists, google_ips, cf_ips


def read_domains(path: str) -> List[str]:
    """Read domains from file, skipping blank lines and # comments"""
    try:
        with open(path, 'r') as f:
            return [line.strip() for line in f
                    if line.strip() and not line.strip().startswith('#')]
    except OSError as e:
        print(f"Error: cannot read domain file '{path}': {e.strerror}", file=sys.stderr)
        sys.exit(1)


def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description='Test whether domains are blocked by DNS firewall services '
                    '(Quad9 and Cloudflare Security) using DNS-over-HTTPS.',
        epilog='examples:\n'
               '  %(prog)s                          check domains from fqdns.txt\n'
               '  %(prog)s -f domains.txt -o out.csv\n'
               '  %(prog)s -d example.com -d malware.example -v\n'
               '  %(prog)s --no-log --timeout 10',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument('-f', '--file', default='fqdns.txt', metavar='FILE',
                        help='file with one domain per line, blank lines and '
                             '#-comments are skipped (default: %(default)s)')
    parser.add_argument('-d', '--domain', action='append', metavar='FQDN',
                        help='check this domain instead of reading a file '
                             '(may be given multiple times)')
    parser.add_argument('-o', '--output', metavar='FILE',
                        help='write CSV results to FILE instead of stdout')
    parser.add_argument('-l', '--log-file', metavar='FILE',
                        help='log file (default: dns_checks_<timestamp>.log)')
    parser.add_argument('--no-log', action='store_true',
                        help='do not write a log file')
    parser.add_argument('-t', '--timeout', type=float, default=5.0, metavar='SEC',
                        help='timeout per DoH query in seconds (default: %(default)s)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='also print log messages to stderr')
    parser.add_argument('-V', '--version', action='version',
                        version='%(prog)s ' + __version__)
    return parser.parse_args(argv)


def run_checks(fqdns: List[str], timeout: float, out: TextIO) -> Dict[str, int]:
    """Check all domains, write CSV to `out`, return summary counters"""
    stats = {'checked': 0, 'nonexistent': 0, 'quad9_blocked': 0, 'cloudflare_blocked': 0}

    print(CSV_HEADER, file=out)

    for fqdn in fqdns:
        # First check if domain exists and get IPs
        exists, google_ips, cf_ips = domain_exists(fqdn, timeout)
        if not exists:
            stats['nonexistent'] += 1
            continue

        # Check with security DNS providers
        quad9_result = check_doh(fqdn, 'quad9', timeout)
        cf_security_result = check_doh(fqdn, 'cloudflare_security', timeout)

        quad9_blocked = is_blocked(quad9_result, 'quad9')
        cf_blocked = is_blocked(cf_security_result, 'cloudflare_security')

        # Log full responses
        logging.info(f"Quad9 response for {fqdn}: {json.dumps(quad9_result)}")
        logging.info(f"Cloudflare Security response for {fqdn}: {json.dumps(cf_security_result)}")

        # Output result
        quad9_status = 'BLOCKED' if quad9_blocked else 'OK'
        cf_status = 'BLOCKED' if cf_blocked else 'OK'
        print(f"{fqdn};{quad9_status};{cf_status};{google_ips};{cf_ips}", file=out)
        out.flush()

        stats['checked'] += 1
        stats['quad9_blocked'] += quad9_blocked
        stats['cloudflare_blocked'] += cf_blocked

    return stats


def main():
    signal.signal(signal.SIGINT, signal_handler)
    args = parse_args(sys.argv[1:])

    if args.no_log:
        log_filename = None
    elif args.log_file:
        log_filename = args.log_file
    else:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        log_filename = f'dns_checks_{timestamp}.log'
    setup_logging(log_filename, args.verbose)

    fqdns = args.domain if args.domain else read_domains(args.file)
    if not fqdns:
        print("Error: no domains to check", file=sys.stderr)
        sys.exit(1)

    try:
        if args.output:
            with open(args.output, 'w') as out:
                stats = run_checks(fqdns, args.timeout, out)
        else:
            stats = run_checks(fqdns, args.timeout, sys.stdout)

        summary = (f"Checked {stats['checked']} domain(s): "
                   f"{stats['quad9_blocked']} blocked by Quad9, "
                   f"{stats['cloudflare_blocked']} blocked by Cloudflare Security, "
                   f"{stats['nonexistent']} did not resolve")
        logging.info(summary)
        print(summary, file=sys.stderr)
    except OSError as e:
        print(f"Error: cannot write output file '{args.output}': {e.strerror}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"An error occurred: {str(e)}", file=sys.stderr)
        sys.exit(1)
    finally:
        cleanup()


if __name__ == "__main__":
    main()
