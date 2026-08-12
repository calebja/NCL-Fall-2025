#!/usr/bin/env python3
"""
param_fuzzer.py

Lightweight, command-line stand-in for a quick Burp Intruder "sniper" sweep:
substitutes each line of a wordlist into a FUZZ placeholder in a URL (or POST
body), sends the request, and reports anything whose response status code,
length, or timing stands out from the baseline -- so you know which values
are worth pulling into Burp Repeater for closer manual review.

IMPORTANT: Only run this against systems you own or are explicitly
authorized to test (e.g., an NCL challenge box, your own lab VM). Sending
automated requests to systems without authorization may be illegal.

Usage:
    # GET request, FUZZ in the URL
    python param_fuzzer.py "https://target.example/search?q=FUZZ" wordlist.txt

    # POST request, FUZZ in the body
    python param_fuzzer.py "https://target.example/login" wordlist.txt \\
        --method POST --data "username=admin&password=FUZZ"

    # Only show results that differ from the baseline response
    python param_fuzzer.py "https://target.example/page?id=FUZZ" wordlist.txt --diff-only
"""

import argparse
import sys
import time

import requests

FUZZ_TOKEN = "FUZZ"


def load_wordlist(path):
    with open(path, "r", errors="replace") as f:
        return [line.rstrip("\n") for line in f if line.strip()]


def send_request(session, method, url, data, headers, timeout):
    start = time.perf_counter()
    try:
        resp = session.request(method, url, data=data, headers=headers,
                                timeout=timeout, allow_redirects=False)
        elapsed = time.perf_counter() - start
        return resp.status_code, len(resp.content), elapsed, None
    except requests.RequestException as exc:
        elapsed = time.perf_counter() - start
        return None, None, elapsed, str(exc)


def main():
    parser = argparse.ArgumentParser(
        description="Substitute wordlist values into a FUZZ placeholder and diff responses."
    )
    parser.add_argument("url", help="Target URL, with FUZZ marking the injection point")
    parser.add_argument("wordlist", help="Path to a newline-delimited wordlist")
    parser.add_argument("--method", default="GET", choices=["GET", "POST"],
                         help="HTTP method (default GET)")
    parser.add_argument("--data", default=None,
                         help="POST body template, with FUZZ marking the injection point")
    parser.add_argument("--header", action="append", default=[],
                         help="Extra header as 'Name: value' (repeatable)")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay between requests, in seconds")
    parser.add_argument("--diff-only", action="store_true",
                         help="Only print results that differ from the baseline (first) response")

    args = parser.parse_args()

    if FUZZ_TOKEN not in args.url and (not args.data or FUZZ_TOKEN not in args.data):
        print(f"error: no {FUZZ_TOKEN} placeholder found in --url or --data", file=sys.stderr)
        sys.exit(1)

    headers = {}
    for h in args.header:
        if ":" not in h:
            print(f"error: malformed header {h!r}, expected 'Name: value'", file=sys.stderr)
            sys.exit(1)
        name, value = h.split(":", 1)
        headers[name.strip()] = value.strip()

    words = load_wordlist(args.wordlist)
    print(f"Loaded {len(words)} payload(s) from {args.wordlist}\n")

    session = requests.Session()
    baseline_status = baseline_len = None

    print(f"{'PAYLOAD':<30} {'STATUS':>6} {'LENGTH':>8} {'TIME(s)':>8}  NOTE")
    print("-" * 70)

    for i, word in enumerate(words):
        url = args.url.replace(FUZZ_TOKEN, word)
        data = args.data.replace(FUZZ_TOKEN, word) if args.data else None

        status, length, elapsed, error = send_request(
            session, args.method, url, data, headers, args.timeout
        )

        if i == 0:
            baseline_status, baseline_len = status, length

        note = ""
        if error:
            note = f"ERROR: {error}"
        else:
            if status != baseline_status:
                note += "status differs  "
            if baseline_len is not None and length is not None and abs(length - baseline_len) > 5:
                note += "length differs"

        if args.diff_only and not note and not error:
            continue

        display_word = (word[:27] + "...") if len(word) > 30 else word
        status_display = status if status is not None else "ERR"
        length_display = length if length is not None else "-"
        print(f"{display_word:<30} {status_display!s:>6} {length_display!s:>8} {elapsed:8.3f}  {note}")

        if args.delay:
            time.sleep(args.delay)


if __name__ == "__main__":
    main()
