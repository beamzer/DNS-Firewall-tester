# DNS Firewall Checker

A Python utility that checks if DNS queries for a list of websites (FQDNs) are being blocked by DNS firewall services such as the SURF DNS Firewall, Quad9 and Cloudflare Malware Blocking. The script leverages DNS over HTTPS (DoH) and, for SURF, DNS over TLS (DoT) to bypass interference from local security services like enterprise DNS servers or network firewalls.

## Features

- Reads a list of fully qualified domain names (FQDNs) from a text file (`fqdns.txt`).
- Performs DNS queries using DoH endpoints for enhanced privacy and to bypass local DNS restrictions.
- Supports testing against multiple DNS providers:
  - SURF DNS Firewall (two resolvers, via DoT on port 853)
  - Quad9
  - Cloudflare Security service
- Supports retrieving additional DNS resolution information (e.g., Google and Cloudflare IPs).
- Outputs results in a CSV format with semicolon (;) separated values.

## Output Format

The output is a CSV file with the following format:

query;surf-1;surf-2;quad9;cloudflare_security;google_ips;cloudflare_ips  
example.com;OK;OK;OK;OK;1.2.3.4,1.2.3.5;4.5.6.7,4.5.6.8

- **query** – Domain name queried.
- **surf-1**, **surf-2** – Result through the SURF DNS Firewall resolvers (Tilburg and Amsterdam) via DoT. `BLOCKED` means the answer is a CNAME into SURF's RPZ landing-page domain (`rpz.surfdomeinen.nl`).
- **quad9** – Result of the DNS query through Quad9's DoH service.
- **cloudflare_security** – Result through Cloudflare's security focused DoH endpoint.
- **google_ips** – Comma-separated list of IPs returned from Google (if used).
- **cloudflare_ips** – Comma-separated list of IPs returned from Cloudflare (if used).

Pass `-p`/`--pretty` for a human-readable report instead, with one DNS server's outcome per line:

    isitblocked.org
      surf-1               OK  74.208.236.124
      surf-2               OK  74.208.236.124
      google               74.208.236.124
      cloudflare           74.208.236.124
      quad9                BLOCKED (NXDOMAIN)
      cloudflare_security  OK  74.208.236.124

## Requirements

- Python 3.7 or higher
- Required Python packages:
  - `httpx` for making HTTP requests to DoH endpoints (Quad9's endpoint requires HTTP/2).
  - `h2` so httpx can speak HTTP/2.

Install the dependencies using pip:

  pip install httpx h2

## Usage

1. **Prepare the fqdns.txt file**

   Create a file named `fqdns.txt` in the project directory (or any file passed with `-f`). Add one fully qualified domain name per line. Blank lines and lines starting with `#` are ignored. For example:

       # domains to test
       example.com
       example.org
       google.com

   **Optional: generate it from ThreatFox.** `threatfox_fqdns.py` builds `fqdns.txt` from the `ioc_type: url` entries of the [ThreatFox API](https://threatfox.abuse.ch/api/), so you can test against fresh malware URLs. It needs a free abuse.ch Auth-Key in the environment variable `ABUSE_CH_KEY`:

       export ABUSE_CH_KEY=your-key
       python threatfox_fqdns.py                 # IOCs of the last day, writes fqdns.txt
       python threatfox_fqdns.py -d 7 -n 200     # last 7 days, at most 200 FQDNs
       python threatfox_fqdns.py -o urls.txt     # write to another file

   The hostname is taken from each URL, lowercased and de-duplicated. URLs that use a bare IP address are skipped. The API only returns IOCs from the last 7 days, so `-d` accepts 1-7.

2. **Run the Script**

       python checker.py

   The script reads the domains from `fqdns.txt`, prints CSV results to stdout and writes a detailed log to `dns_checks_<timestamp>.log`. A summary line is printed to stderr when done.

### Command line options

    usage: checker.py [-h] [-f FILE] [-d FQDN] [-o FILE] [-p] [-l FILE] [--no-log]
                      [-t SEC] [-v] [-V]

    -f, --file FILE      file with one domain per line (default: fqdns.txt)
    -d, --domain FQDN    check this domain instead of reading a file
                         (may be given multiple times)
    -o, --output FILE    write CSV results to FILE instead of stdout
    -p, --pretty         print a human-readable report per domain instead of CSV
    --no-log             do not write a log file
    -s, --stats          print statistics per resolver to stderr when done
    -q, --quiet          do not print individual results to stdout
    -l, --results-log    also write results to log-<datetime>.txt
    --log-file FILE      debug log file (default: dns_checks_<timestamp>.log)
    -t, --timeout SEC    timeout per DoH query in seconds (default: 5.0)
    -v, --verbose        also print log messages to stderr
    -V, --version        show program's version number and exit

Examples:

    python checker.py                          # check domains from fqdns.txt
    python checker.py -f domains.txt -o out.csv
    python checker.py -d example.com -d malware.testcategory.com -v
    python checker.py --no-log --timeout 10
    python checker.py -d example.com --pretty  # human-readable, one server per line

3. **Configure or customize DoH endpoints**

   The script is pre-configured to use specific DoH endpoints for Quad9, Cloudflare, Google, etc. You can edit the `DOH_ENDPOINTS` dictionary in the script to add or modify endpoints as needed. The SURF resolvers are in `DOT_SERVERS`; they only speak DoT, so outbound TCP/853 to `192.87.36.37` and `192.87.106.107` must be allowed, and your IP must be in SURF's allowed range. Their TLS certificate comes from a private CA, so it is not verified.

## How It Works

- The script reads each domain from the `fqdns.txt` file.
- For each domain, the script sends DNS queries via DoH to pre-configured endpoints for:
  - SURF (DoT)
  - Quad9
  - Cloudflare Security (and optionally others like Google)
- The responses are analyzed to determine if the query was successful (output "OK") or if it was blocked or tampered with.
- Finally, the results for each domain are compiled into a semicolon-separated CSV format.

## Example

Assuming `fqdns.txt` contains:

    example.com
    example.net

The resulting output may look like:

    query;surf-1;surf-2;quad9;cloudflare_security;google_ips;cloudflare_ips
    example.com;OK;OK;OK;OK;1.2.3.4,1.2.3.5;4.5.6.7,4.5.6.8
    example.net;OK;OK;OK;BLOCKED;1.2.3.6,1.2.3.7;4.5.6.9,4.5.6.10

## Customization

- **Logging and Error Handling:**  
  Modify the script to enhance logging, add exception handling, or write output to a file.
  
- **Additional Endpoints:**  
  You can expand the script to include additional DoH endpoints. Update the code to send queries and parse responses accordingly.

- **Output Format:**  
  While the default is CSV, you can modify the script to output JSON or any other preferred format.

## Contributing

Contributions are welcome! If you have ideas for improvements or bug fixes, feel free to fork the repository and submit a pull request.

## License

This project is licensed under the CC BY-NC 4.0 License. See the [LICENSE](LICENSE) file for details.

## Disclaimer

This script is provided for informational and educational purposes only. The authors are not responsible for any misuse or damage caused by running this script.

Happy querying!
