#!/usr/bin/env python3
"""
log_parser.py

Parses web server access logs in the "combined" log format (Apache/Nginx
default) into a structured pandas DataFrame, then surfaces the handful of
views I always end up wanting first during a log-analysis challenge:

  - top source IPs by request count
  - HTTP status code breakdown
  - request bursts (requests per time window, to spot brute force / scanning)
  - free-text / regex search across the raw log lines

Usage:
    python log_parser.py access.log --top-ips --status-codes
    python log_parser.py access.log --burst-window 60
    python log_parser.py access.log --search "POST /login"
    python log_parser.py access.log --regex "cmd=.*"
"""

import argparse
import re
import sys
from collections import Counter

import pandas as pd

# Combined Log Format:
# 127.0.0.1 - frank [10/Oct/2023:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0"
COMBINED_LOG_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<size>\S+) '
    r'"(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)"'
)

TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_log_file(path: str) -> pd.DataFrame:
    """Read a combined-format log file into a DataFrame. Lines that don't
    match the expected format are kept in a separate 'unparsed' list so
    nothing is silently dropped."""
    rows = []
    unparsed = []

    with open(path, "r", errors="replace") as f:
        for line_num, line in enumerate(f, start=1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            match = COMBINED_LOG_RE.match(line)
            if match:
                row = match.groupdict()
                row["status"] = int(row["status"])
                row["size"] = 0 if row["size"] == "-" else int(row["size"])
                row["line_num"] = line_num
                row["raw"] = line
                rows.append(row)
            else:
                unparsed.append((line_num, line))

    if unparsed:
        print(f"[!] {len(unparsed)} line(s) did not match the expected "
              f"combined log format and were skipped (see --show-unparsed).",
              file=sys.stderr)

    df = pd.DataFrame(rows)
    if not df.empty:
        df["timestamp_dt"] = pd.to_datetime(
            df["timestamp"], format=TIMESTAMP_FORMAT, errors="coerce"
        )
    df.attrs["unparsed"] = unparsed
    return df


def show_top_ips(df: pd.DataFrame, n: int = 15) -> None:
    print(f"\n=== Top {n} source IPs by request count ===")
    counts = df["ip"].value_counts().head(n)
    for ip, count in counts.items():
        print(f"{count:>8}  {ip}")


def show_status_codes(df: pd.DataFrame) -> None:
    print("\n=== HTTP status code breakdown ===")
    counts = df["status"].value_counts().sort_index()
    for status, count in counts.items():
        print(f"{status:>8}  {count}")


def show_bursts(df: pd.DataFrame, window_seconds: int = 60, threshold: int = 20) -> None:
    """Flag time windows where a single IP made an unusually high number of
    requests -- useful for spotting brute force / scanning behavior."""
    print(f"\n=== Request bursts (>{threshold} requests/{window_seconds}s from one IP) ===")
    if "timestamp_dt" not in df.columns or df["timestamp_dt"].isna().all():
        print("No parseable timestamps available.")
        return

    df = df.dropna(subset=["timestamp_dt"]).copy()
    df["window"] = df["timestamp_dt"].dt.floor(f"{window_seconds}s")

    grouped = df.groupby(["ip", "window"]).size().reset_index(name="count")
    flagged = grouped[grouped["count"] > threshold].sort_values("count", ascending=False)

    if flagged.empty:
        print("No bursts found above threshold.")
        return

    for _, row in flagged.iterrows():
        print(f"{row['count']:>6} req  {row['ip']:<16}  window starting {row['window']}")


def search_logs(df: pd.DataFrame, pattern: str, use_regex: bool) -> None:
    print(f"\n=== Search results for {'regex' if use_regex else 'substring'}: {pattern!r} ===")
    if use_regex:
        mask = df["raw"].str.contains(pattern, regex=True, na=False)
    else:
        mask = df["raw"].str.contains(re.escape(pattern), regex=True, na=False)

    matches = df[mask]
    print(f"{len(matches)} matching line(s)")
    for _, row in matches.iterrows():
        print(f"  L{row['line_num']}: {row['raw']}")


def main():
    parser = argparse.ArgumentParser(description="Triage a combined-format access log.")
    parser.add_argument("logfile", help="Path to the access log file")
    parser.add_argument("--top-ips", type=int, nargs="?", const=15, default=None,
                         help="Show top N source IPs (default 15)")
    parser.add_argument("--status-codes", action="store_true",
                         help="Show HTTP status code breakdown")
    parser.add_argument("--burst-window", type=int, default=None,
                         help="Window size in seconds for burst detection")
    parser.add_argument("--burst-threshold", type=int, default=20,
                         help="Request count threshold to flag a burst (default 20)")
    parser.add_argument("--search", type=str, default=None,
                         help="Substring search across raw log lines")
    parser.add_argument("--regex", type=str, default=None,
                         help="Regex search across raw log lines")
    parser.add_argument("--show-unparsed", action="store_true",
                         help="Print lines that failed to match the log format")

    args = parser.parse_args()

    df = parse_log_file(args.logfile)
    if df.empty:
        print("No parseable log entries found.", file=sys.stderr)
        sys.exit(1)

    print(f"Parsed {len(df)} log entries from {args.logfile}")

    ran_any = False
    if args.top_ips is not None:
        show_top_ips(df, args.top_ips)
        ran_any = True
    if args.status_codes:
        show_status_codes(df)
        ran_any = True
    if args.burst_window is not None:
        show_bursts(df, args.burst_window, args.burst_threshold)
        ran_any = True
    if args.search:
        search_logs(df, args.search, use_regex=False)
        ran_any = True
    if args.regex:
        search_logs(df, args.regex, use_regex=True)
        ran_any = True
    if args.show_unparsed:
        unparsed = df.attrs.get("unparsed", [])
        print(f"\n=== {len(unparsed)} unparsed line(s) ===")
        for line_num, line in unparsed:
            print(f"  L{line_num}: {line}")
        ran_any = True

    if not ran_any:
        print("\nNo view selected -- showing top IPs and status codes by default.")
        show_top_ips(df)
        show_status_codes(df)


if __name__ == "__main__":
    main()
