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
import contextlib
import base64
import json
import logging
import signal
import socket
import ssl
import struct
import sys
from collections import Counter
from datetime import datetime
from typing import Dict, List, TextIO, Tuple

import httpx

__version__ = '1.1.0'

# Define DoH endpoints
DOH_ENDPOINTS = {
    'google': 'https://dns.google/resolve',
    'cloudflare': 'https://cloudflare-dns.com/dns-query',
    # Quad9's JSON API only listens on port 5053, which many firewalls block
    # outbound. This is the standard RFC 8484 wire-format endpoint on port
    # 443 instead, which Quad9 requires to be spoken over HTTP/2.
    'quad9': 'https://dns.quad9.net/dns-query',
    'cloudflare_security': 'https://security.cloudflare-dns.com/dns-query'
}

# SURF DNS Firewall resolvers: DNS-over-TLS (port 853) only, no DoH.
# ns0-filtered.tilburg1.surf.net / ns0-filtered.amsterdam1.surf.net
DOT_SERVERS = {
    'surf-1': ('192.87.36.37', 'ns0-filtered.tilburg1.surf.net'),
    'surf-2': ('192.87.106.107', 'ns0-filtered.amsterdam1.surf.net'),
}
DOT_PORT = 853
# SURF blocks via an RPZ that CNAMEs the query to a landing page here
SURF_RPZ_SUFFIX = 'rpz.surfdomeinen.nl'

CSV_HEADER = ('query;surf-1;surf-2;quad9;cloudflare_security;'
              'google_ips;cloudflare_ips')

# DNS RCODEs (per RFC 1035) used in DoH JSON 'Status' fields
RCODE_NOERROR = 0
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
STATUS_QUERY_FAILED = -1  # our own marker for a failed HTTP request

session = httpx.Client(http2=True)


def signal_handler(_signum, _frame):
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


def build_dns_query(fqdn: str) -> bytes:
    """Build a minimal RFC 1035 wire-format DNS query for an A record"""
    header = struct.pack('!HHHHHH', 0, 0x0100, 1, 0, 0, 0)  # ID=0, RD=1, QDCOUNT=1
    qname = b''.join(
        struct.pack('B', len(label)) + label.encode('ascii')
        for label in fqdn.strip('.').split('.')
    ) + b'\x00'
    question = qname + struct.pack('!HH', 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def _read_dns_name(data: bytes, offset: int) -> Tuple[str, int]:
    """Read a (possibly compressed) DNS name; return (name, offset after it)"""
    labels = []
    end_offset = None
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            if end_offset is None:
                end_offset = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode('ascii', errors='replace'))
        offset += length
    return '.'.join(labels), (end_offset if end_offset is not None else offset)


def parse_dns_wire_response(data: bytes) -> Dict:
    """Parse an RFC 1035 wire-format DNS response into the DoH JSON response shape"""
    flags = struct.unpack('!H', data[2:4])[0]
    rcode = flags & 0x000F
    qdcount, ancount = struct.unpack('!HH', data[4:8])

    offset = 12
    for _ in range(qdcount):
        _, offset = _read_dns_name(data, offset)
        offset += 4  # QTYPE + QCLASS

    answers = []
    for _ in range(ancount):
        _, offset = _read_dns_name(data, offset)
        rtype, _, ttl, rdlength = struct.unpack('!HHIH', data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        if rtype == 5:  # CNAME
            target, _ = _read_dns_name(data, offset)
            answers.append({'type': rtype, 'TTL': ttl, 'data': target})
        elif rtype == 1 and len(rdata) == 4:  # A record
            answers.append({'type': rtype, 'TTL': ttl, 'data': '.'.join(str(b) for b in rdata)})
        offset += rdlength

    return {'Status': rcode, 'Answer': answers}


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    """Read exactly `count` bytes from a socket"""
    buf = b''
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise ConnectionError('connection closed by server')
        buf += chunk
    return buf


def check_dot(fqdn: str, provider: str, timeout: float) -> Dict:
    """Perform a DNS-over-TLS query (RFC 7858), normalized to the DoH JSON shape"""
    address, hostname = DOT_SERVERS[provider]  # hostname kept for reference/SNI
    try:
        query = build_dns_query(fqdn)
        # SURF's DoT certificate is issued by a private CA ("SURF Filtered DNS
        # Server CA") for resolver-filtered.surfnet.nl, so it cannot be verified
        # against public roots. We only query two fixed, known IPs to see
        # whether a domain is filtered, so verification is skipped.
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((address, DOT_PORT), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as tls:
                tls.sendall(struct.pack('!H', len(query)) + query)
                length = struct.unpack('!H', _recv_exact(tls, 2))[0]
                return parse_dns_wire_response(_recv_exact(tls, length))
    except Exception as e:  # pylint: disable=broad-exception-caught
        logging.error("DoT error with %s for %s: %s", provider, fqdn, e)
        return {'Status': STATUS_QUERY_FAILED, 'Error': str(e)}


def check_doh(fqdn: str, provider: str, timeout: float) -> Dict:
    """Perform DoH query and return full response, normalized to the DoH JSON shape"""
    try:
        if provider == 'quad9':
            # Quad9's DoH endpoint only speaks RFC 8484 wire-format over HTTP/2,
            # not the JSON GET API the other providers support.
            encoded = base64.urlsafe_b64encode(build_dns_query(fqdn)).rstrip(b'=').decode('ascii')
            response = session.get(
                DOH_ENDPOINTS[provider],
                headers={'accept': 'application/dns-message'},
                params={'dns': encoded},
                timeout=timeout
            )
            response.raise_for_status()
            return parse_dns_wire_response(response.content)

        response = session.get(
            DOH_ENDPOINTS[provider],
            headers={'accept': 'application/dns-json'},
            params={'name': fqdn, 'type': 'A'},
            timeout=timeout
        )
        response.raise_for_status()
        return response.json()
    except Exception as e:  # pylint: disable=broad-exception-caught
        # Deliberately broad: network errors, HTTP errors and malformed
        # wire-format responses must all degrade to STATUS_QUERY_FAILED
        # rather than crash the whole run.
        logging.error("DoH error with %s for %s: %s", provider, fqdn, e)
        return {'Status': STATUS_QUERY_FAILED, 'Error': str(e)}


def get_ip_addresses(response: Dict) -> str:
    """Extract IP addresses from DNS response"""
    if response.get('Status') == STATUS_QUERY_FAILED:
        return 'ERROR'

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
    if provider.startswith('surf'):
        # SURF answers with a CNAME into its RPZ landing-page domain
        return any(answer.get('type') == 5 and
                   answer.get('data', '').lower().rstrip('.').endswith(SURF_RPZ_SUFFIX)
                   for answer in response.get('Answer', []))
    if provider == 'cloudflare_security':
        # Cloudflare Security answers 0.0.0.0 for blocked domains
        answers = response.get('Answer', [])
        return any(answer.get('data') == '0.0.0.0' for answer in answers)
    return False


def result_label(response: Dict, provider: str) -> str:
    """Return 'OK' / 'BLOCKED' / 'ERROR' for a security-provider response.

    A failed query (timeout, network error, ...) must not be reported as
    'OK' -- that would silently claim a domain is not blocked when we
    simply couldn't determine that either way.
    """
    if response.get('Status') == STATUS_QUERY_FAILED:
        return 'ERROR'
    return 'BLOCKED' if is_blocked(response, provider) else 'OK'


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
        logging.info("Domain %s does not exist (confirmed by both Google and Cloudflare)", fqdn)

    return exists, google_ips, cf_ips


def read_domains(path: str) -> List[str]:
    """Read domains from file, skipping blank lines and # comments"""
    try:
        with open(path, 'r', encoding='utf-8') as f:
            return [line.strip() for line in f
                    if line.strip() and not line.strip().startswith('#')]
    except OSError as e:
        print(f"Error: cannot read domain file '{path}': {e.strerror}", file=sys.stderr)
        sys.exit(1)


def parse_args(argv: List[str]) -> argparse.Namespace:
    """Parse command-line arguments"""
    parser = argparse.ArgumentParser(
        description='Test whether domains are blocked by DNS firewall services '
                    '(SURF, Quad9 and Cloudflare Security) using DNS-over-TLS/HTTPS.',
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
    parser.add_argument('-p', '--pretty', action='store_true',
                        help='print a human-readable report per domain instead of CSV')
    parser.add_argument('-s', '--stats', action='store_true',
                        help='print statistics per resolver to stderr when done')
    parser.add_argument('-q', '--quiet', action='store_true',
                        help='do not print the individual results to stdout '
                             '(-o and -l files are still written)')
    parser.add_argument('-l', '--results-log', action='store_true',
                        help='also write the individual results to '
                             'log-<YYYYmmdd_HHMMSS>.txt')
    parser.add_argument('--log-file', metavar='FILE',
                        help='debug log file (default: dns_checks_<timestamp>.log)')
    parser.add_argument('--no-log', action='store_true',
                        help='do not write a log file')
    parser.add_argument('-t', '--timeout', type=float, default=5.0, metavar='SEC',
                        help='timeout per DoH query in seconds (default: %(default)s)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='also print log messages to stderr')
    parser.add_argument('-V', '--version', action='version',
                        version='%(prog)s ' + __version__)
    return parser.parse_args(argv)


def format_security_result(response: Dict, status: str) -> str:
    """Format a quad9/cloudflare_security result for pretty display.

    Shows the actual IPs returned instead of a bare 'OK', so it's possible
    to see, e.g., that a domain resolves to real addresses through a
    security resolver that isn't blocking it -- not just take 'OK' on faith.
    """
    if status == 'ERROR':
        return 'ERROR'
    ips = get_ip_addresses(response)
    if status == 'BLOCKED' and any(a.get('type') == 5 for a in response.get('Answer', [])):
        ips = 'RPZ landing page ' + ips
    if status == 'BLOCKED':
        if ips in ('NO_ANSWER', 'NO_A_RECORDS'):
            ips = 'NXDOMAIN'
        return f'BLOCKED ({ips})'
    return f'OK  {ips}'


def print_pretty(fqdn: str, rows: List[Tuple[str, str]], out: TextIO) -> None:
    """Print a human-readable, one-server-per-line report for a single domain"""
    label_width = max(len(label) for label, _ in rows)
    print(fqdn, file=out)
    for label, value in rows:
        print(f"  {label:<{label_width}}  {value}", file=out)
    print(file=out)


def print_pretty_nonexistent(fqdn: str, out: TextIO) -> None:
    """Print the pretty-mode report for a domain that doesn't resolve"""
    print(fqdn, file=out)
    print("  does not resolve", file=out)
    print(file=out)


class Tee:
    """File-like object that writes to several streams (none = discard)"""

    def __init__(self, *streams: TextIO):
        self.streams = streams

    def write(self, text: str) -> int:
        """Write to every stream"""
        for stream in self.streams:
            stream.write(text)
        return len(text)

    def flush(self) -> None:
        """Flush every stream"""
        for stream in self.streams:
            stream.flush()


def alert_surf_mismatch(fqdn: str, results: Dict[str, Tuple[Dict, str]]) -> bool:
    """Alert on stderr if surf-1 and surf-2 disagree; return True if they do"""
    (resp1, label1), (resp2, label2) = results['surf-1'], results['surf-2']
    if label1 == label2:
        return False
    message = (f"ALERT: surf-1 and surf-2 differ for {fqdn}: "
               f"surf-1={format_security_result(resp1, label1)}; "
               f"surf-2={format_security_result(resp2, label2)}")
    print(message, file=sys.stderr)
    logging.warning(message)
    return True


def query_security_resolvers(fqdn: str, timeout: float) -> Dict[str, Tuple[Dict, str]]:
    """Query every security resolver; return {name: (response, label)} in output order"""
    responses = {name: check_dot(fqdn, name, timeout) for name in DOT_SERVERS}
    responses['quad9'] = check_doh(fqdn, 'quad9', timeout)
    responses['cloudflare_security'] = check_doh(fqdn, 'cloudflare_security', timeout)
    for name, response in responses.items():
        logging.info("%s response for %s: %s", name, fqdn, json.dumps(response))
    return {name: (response, result_label(response, name))
            for name, response in responses.items()}


def check_and_report(fqdn: str, timeout: float, out: TextIO, pretty: bool) -> Dict:
    """Check a single domain, print its result, and return its block flags"""
    exists, google_ips, cf_ips = domain_exists(fqdn, timeout)
    if not exists:
        if pretty:
            print_pretty_nonexistent(fqdn, out)
        return {'exists': False}

    results = query_security_resolvers(fqdn, timeout)

    if pretty:
        rows = [(name, format_security_result(*results[name])) for name in DOT_SERVERS]
        rows += [('google', google_ips), ('cloudflare', cf_ips)]
        rows += [(name, format_security_result(*results[name]))
                 for name in ('quad9', 'cloudflare_security')]
        print_pretty(fqdn, rows, out)
    else:
        labels = [results[name][1] for name in
                  (*DOT_SERVERS, 'quad9', 'cloudflare_security')]
        print(';'.join([fqdn, *labels, google_ips, cf_ips]), file=out)
    out.flush()

    return {
        'exists': True,
        'labels': {name: label for name, (_, label) in results.items()},
        'surf_mismatch': alert_surf_mismatch(fqdn, results),
        'surf_blocked': all(is_blocked(results[name][0], name) for name in DOT_SERVERS),
        'quad9_blocked': is_blocked(results['quad9'][0], 'quad9'),
        'cloudflare_blocked': is_blocked(results['cloudflare_security'][0],
                                         'cloudflare_security'),
    }


def run_checks(fqdns: List[str], timeout: float, out: TextIO,
                pretty: bool = False) -> Dict:
    """Check all domains, write results to `out`, return summary counters"""
    stats = {'checked': 0, 'nonexistent': 0, 'surf_blocked': 0,
             'quad9_blocked': 0, 'cloudflare_blocked': 0, 'surf_mismatch': 0,
             'labels': {}}

    if not pretty:
        print(CSV_HEADER, file=out)

    for fqdn in fqdns:
        result = check_and_report(fqdn, timeout, out, pretty)
        if not result['exists']:
            stats['nonexistent'] += 1
            continue
        stats['checked'] += 1
        stats['surf_mismatch'] += result['surf_mismatch']
        for name, label in result['labels'].items():
            stats['labels'].setdefault(name, Counter())[label] += 1
        stats['surf_blocked'] += result['surf_blocked']
        stats['quad9_blocked'] += result['quad9_blocked']
        stats['cloudflare_blocked'] += result['cloudflare_blocked']

    return stats


def format_stats(stats: Dict) -> str:
    """Format the statistics report printed by -s"""
    lines = [f"Domains in list:      {stats['checked'] + stats['nonexistent']}",
             f"Did not resolve:      {stats['nonexistent']}",
             f"Checked:              {stats['checked']}",
             f"surf-1/surf-2 differ: {stats['surf_mismatch']}",
             f"Blocked by SURF (both): {stats['surf_blocked']}",
             "",
             f"{'resolver':<20}{'OK':>6}{'BLOCKED':>9}{'ERROR':>7}{'blocked %':>11}"]
    for name in (*DOT_SERVERS, 'quad9', 'cloudflare_security'):
        counts = stats['labels'].get(name, Counter())
        total = sum(counts.values())
        pct = f"{100 * counts['BLOCKED'] / total:.1f}" if total else '-'
        lines.append(f"{name:<20}{counts['OK']:>6}{counts['BLOCKED']:>9}"
                     f"{counts['ERROR']:>7}{pct:>11}")
    return '\n'.join(lines)


def main():
    """Entry point: parse arguments, run checks, print the summary"""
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
        with contextlib.ExitStack() as stack:
            sinks: List[TextIO] = []
            if args.output:
                sinks.append(stack.enter_context(open(args.output, 'w', encoding='utf-8')))
            elif not args.quiet:
                sinks.append(sys.stdout)
            if args.results_log:
                results_name = f"log-{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
                sinks.append(stack.enter_context(open(results_name, 'w', encoding='utf-8')))
                print(f"Writing results to {results_name}", file=sys.stderr)
            stats = run_checks(fqdns, args.timeout, Tee(*sinks), args.pretty)

        if args.stats:
            print(format_stats(stats), file=sys.stderr)

        summary = (f"Checked {stats['checked']} domain(s): "
                   f"{stats['surf_blocked']} blocked by SURF, "
                   f"{stats['quad9_blocked']} blocked by Quad9, "
                   f"{stats['cloudflare_blocked']} blocked by Cloudflare Security, "
                   f"{stats['nonexistent']} did not resolve")
        logging.info(summary)
        print(summary, file=sys.stderr)
    except OSError as e:
        print(f"Error: cannot write output file '{args.output}': {e.strerror}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:  # pylint: disable=broad-exception-caught
        # Top-level catch-all so the CLI reports a clean message and exit
        # code instead of a raw traceback for any unexpected error.
        print(f"An error occurred: {str(e)}", file=sys.stderr)
        sys.exit(1)
    finally:
        cleanup()


if __name__ == "__main__":
    main()
