#!/usr/bin/env python3
"""Build a fqdns.txt for checker.py from ThreatFox ioc_type "url" entries.

Uses the ThreatFox API (https://threatfox.abuse.ch/api/), which needs an
Auth-Key. The key is read from the environment variable ABUSE.CH_KEY
(ABUSE_CH_KEY is accepted as a fallback, since most shells cannot export
a name containing a dot).

The API only returns IOCs from the last 1-7 days.
"""

import argparse
import ipaddress
import os
import sys
from typing import Iterable, List, Optional
from urllib.parse import urlsplit

import httpx

API_URL = 'https://threatfox-api.abuse.ch/api/v1/'
KEY_ENV_VARS = ('ABUSE.CH_KEY', 'ABUSE_CH_KEY')


def get_auth_key() -> Optional[str]:
    """Return the abuse.ch Auth-Key from the environment, if set"""
    for name in KEY_ENV_VARS:
        if os.environ.get(name):
            return os.environ[name]
    return None


def fetch_iocs(auth_key: str, days: int, timeout: float) -> List[dict]:
    """Fetch the IOCs of the last `days` days from ThreatFox"""
    response = httpx.post(API_URL, headers={'Auth-Key': auth_key},
                          json={'query': 'get_iocs', 'days': days}, timeout=timeout)
    response.raise_for_status()
    body = response.json()
    if body.get('query_status') != 'ok':
        raise RuntimeError(f"ThreatFox API: {body.get('query_status')} "
                           f"{body.get('data', '')}".strip())
    return body.get('data', [])


def hostname_from_url(url: str) -> Optional[str]:
    """Return the hostname of a URL, or None if it is missing or an IP address"""
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    if not host:
        return None
    try:
        ipaddress.ip_address(host)
        return None  # a bare IP is not an FQDN
    except ValueError:
        return host.lower().rstrip('.')


def extract_fqdns(iocs: Iterable[dict]) -> List[str]:
    """Unique FQDNs (in first-seen order) from the ioc_type 'url' entries"""
    seen = {}
    for ioc in iocs:
        if ioc.get('ioc_type') != 'url':
            continue
        host = hostname_from_url(ioc.get('ioc', ''))
        if host:
            seen.setdefault(host, None)
    return list(seen)


def parse_args(argv: List[str]) -> argparse.Namespace:
    """Parse command-line arguments"""
    parser = argparse.ArgumentParser(
        description='Create a fqdns.txt for checker.py from the ThreatFox '
                    'ioc_type "url" entries.')
    parser.add_argument('-o', '--output', default='fqdns.txt', metavar='FILE',
                        help='file to write, one FQDN per line (default: %(default)s)')
    parser.add_argument('-d', '--days', type=int, default=1, choices=range(1, 8),
                        metavar='1-7',
                        help='use IOCs first seen in the last N days (default: %(default)s)')
    parser.add_argument('-n', '--limit', type=int, metavar='N',
                        help='write at most N FQDNs')
    parser.add_argument('-t', '--timeout', type=float, default=30.0, metavar='SEC',
                        help='API timeout in seconds (default: %(default)s)')
    return parser.parse_args(argv)


def main() -> None:
    """Entry point"""
    args = parse_args(sys.argv[1:])
    auth_key = get_auth_key()
    if not auth_key:
        print(f"Error: set the abuse.ch Auth-Key in ${KEY_ENV_VARS[0]}", file=sys.stderr)
        sys.exit(1)

    try:
        iocs = fetch_iocs(auth_key, args.days, args.timeout)
    except (httpx.HTTPError, RuntimeError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    fqdns = extract_fqdns(iocs)
    if args.limit:
        fqdns = fqdns[:args.limit]

    try:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(''.join(f'{fqdn}\n' for fqdn in fqdns))
    except OSError as e:
        print(f"Error: cannot write '{args.output}': {e.strerror}", file=sys.stderr)
        sys.exit(1)

    print(f"Wrote {len(fqdns)} FQDN(s) from {len(iocs)} IOC(s) to {args.output}",
          file=sys.stderr)


if __name__ == '__main__':
    main()
