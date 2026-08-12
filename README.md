# NCL Fall Individual Game Practice Toolkit

These are some supporting scripts I built and used while preparing for / competing in the
National Cyber League (NCL) Fall Individual Game. These are general purpose
practice tools for CTF-style challenges across log analysis, cryptography,
network traffic (PCAP) triage, and web parameter fuzzing, **not** exploits
against any specific target. Everything here is meant to be run against
files/targets you own or are explicitly authorized to test (e.g., NCL's own
challenge environment, or your own lab).

## Results

- Placed in the **top 25%** nationally, NCL Fall Individual Game Standard Bracket
- **Full score** in the Digital Forensics category

## Repo layout

```
.
├── log_analysis/
│   └── log_parser.py       # Regex/pandas-based web log triage (Apache/Nginx combined format)
├── crypto/
│   └── crypto_toolkit.py   # Caesar / single-byte XOR / repeating-key XOR / multi-layer decode helpers
├── pcap/
│   └── pcap_triage.py      # Scapy-based implementation of my Wireshark "first-look" checklist
├── web/
│   └── param_fuzzer.py     # Lightweight Burp-Intruder-style parameter fuzzer using requests
├── requirements.txt
└── README.md
```

## Why these scripts exist

Log analysis and packet capture were my two weakest categories going into
the season. Instead of relying on ad-hoc searching during
timed challenges, I built small reusable tools/checklists for each category
ahead of time so that during competition the work was mostly *adjusting
filters* rather than *writing new logic under time pressure*.

- **`log_parser.py`** - parses combined-format access logs into a structured
  table and surfaces the things I always end up checking: top source IPs,
  status code breakdown, requests per minute (to catch bursts/brute force),
  and free-text/regex search across all fields.
- **`crypto_toolkit.py`** - automates the "try the obvious things first" step
  for unidentified ciphertext: Caesar/ROT brute force, single-byte XOR brute
  force (scored against English letter frequency), repeating-key XOR via a
  known-plaintext crib, and a small multi-layer decode chain (Base64 / Hex /
  ROT13) for stacked encodings.
- **`pcap_triage.py`** - codifies my Wireshark "check this first" checklist
  from the write-up: protocol hierarchy counts, top talkers, and pulling
  transferred files out of HTTP streams before doing any manual
  packet review.
- **`param_fuzzer.py`** - a minimal command-line stand-in for the kind of
  quick Burp Intruder sweep I'd run to see which values in a parameter shift
  the response status/length/content, for later manual review in Burp
  itself.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage examples

```bash
# Log analysis
python log_analysis/log_parser.py access.log --top-ips --status-codes --burst-window 60

# Cryptography
python crypto/crypto_toolkit.py caesar "Wkh vhfuhw lv klgghq"
python crypto/crypto_toolkit.py xor-single-byte ciphertext.bin
python crypto/crypto_toolkit.py xor-repeating ciphertext.bin --crib "flag{"
python crypto/crypto_toolkit.py decode-chain "ZmxhZ3tleGFtcGxlfQ=="

# PCAP triage
python pcap/pcap_triage.py capture.pcap --protocols --conversations --export-http-objects out/

# Web parameter fuzzing (only against authorized targets)
python web/param_fuzzer.py "https://target.example/login?user=FUZZ" wordlist.txt
```

## Disclaimer

These tools are for use in authorized CTF/training environments (e.g., NCL,
personal lab VMs) only. `param_fuzzer.py` in particular should NOT be
pointed at a system you don't have explicit permission to test.
