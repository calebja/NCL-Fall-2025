#!/usr/bin/env python3
"""
crypto_toolkit.py

Small collection of "try the obvious things first" helpers for
unidentified/lightly-obfuscated ciphertext in CTF-style crypto challenges --
the kind of first-pass work CyberChef's Magic wand does automatically, but
scripted for cases that need a bit more control (e.g., scoring candidates,
supplying a known-plaintext crib).

Subcommands:
    caesar            Brute force all 26 Caesar/ROT shifts and rank by
                       English letter-frequency score.
    xor-single-byte   Brute force single-byte XOR key (0-255) against a file,
                       ranked by letter-frequency score.
    xor-repeating     Recover a repeating-key XOR key using a known-plaintext
                       crib (e.g., "flag{"), then decrypt.
    decode-chain      Try common encoding layers (Base64, Hex, ROT13) in
                       sequence to peel back stacked encodings.

Usage:
    python crypto_toolkit.py caesar "Wkh vhfuhw lv klgghq"
    python crypto_toolkit.py xor-single-byte ciphertext.bin
    python crypto_toolkit.py xor-repeating ciphertext.bin --crib "flag{"
    python crypto_toolkit.py decode-chain "ZmxhZ3tleGFtcGxlfQ=="
"""

import argparse
import base64
import binascii
import codecs
import string
from collections import Counter
from itertools import cycle

# Standard English letter frequency (%) for scoring candidate plaintexts.
ENGLISH_FREQ = {
    'a': 8.17, 'b': 1.49, 'c': 2.78, 'd': 4.25, 'e': 12.70, 'f': 2.23,
    'g': 2.02, 'h': 6.09, 'i': 6.97, 'j': 0.15, 'k': 0.77, 'l': 4.03,
    'm': 2.41, 'n': 6.75, 'o': 7.51, 'p': 1.93, 'q': 0.10, 'r': 5.99,
    's': 6.33, 't': 9.06, 'u': 2.76, 'v': 0.98, 'w': 2.36, 'x': 0.15,
    'y': 1.97, 'z': 0.07,
}


def score_english(text: bytes) -> float:
    """Higher score = more likely to be English plaintext. Uses a
    chi-square-style distance between observed and expected English letter
    frequencies (inverted, so higher is better), plus a printability check,
    since correct decodes should be mostly printable ASCII."""
    try:
        s = text.decode("ascii")
    except UnicodeDecodeError:
        return -1e9

    printable = sum(1 for c in s if c in string.printable)
    printable_ratio = printable / max(len(s), 1)
    if printable_ratio < 0.9:
        return -1e9

    letters = [c.lower() for c in s if c.isalpha()]
    if not letters:
        return printable_ratio * 10  # no letters -- fall back to printability only

    observed = Counter(letters)
    n = len(letters)
    chi_square = 0.0
    for letter, expected_pct in ENGLISH_FREQ.items():
        expected_count = expected_pct / 100.0 * n
        observed_count = observed.get(letter, 0)
        if expected_count > 0:
            chi_square += ((observed_count - expected_count) ** 2) / expected_count

    # Lower chi-square = closer to English. Invert so higher score = better,
    # and fold in printability so binary garbage can't win by accident.
    return (1000.0 / (chi_square + 1.0)) + printable_ratio * 10


def caesar_decrypt(text: str, shift: int) -> str:
    result = []
    for ch in text:
        if ch.isupper():
            result.append(chr((ord(ch) - ord('A') - shift) % 26 + ord('A')))
        elif ch.islower():
            result.append(chr((ord(ch) - ord('a') - shift) % 26 + ord('a')))
        else:
            result.append(ch)
    return "".join(result)


def cmd_caesar(args):
    print(f"Brute forcing Caesar/ROT shifts for: {args.ciphertext!r}\n")
    candidates = []
    for shift in range(26):
        plaintext = caesar_decrypt(args.ciphertext, shift)
        score = score_english(plaintext.encode("ascii", errors="ignore"))
        candidates.append((score, shift, plaintext))

    candidates.sort(reverse=True, key=lambda c: c[0])
    print("Ranked candidates (best guess first):")
    for score, shift, plaintext in candidates[:5]:
        print(f"  shift={shift:>2}  score={score:6.2f}  {plaintext}")
    print("\n(Run with all shifts visible below if none of these look right)")
    for score, shift, plaintext in candidates:
        print(f"  shift={shift:>2}: {plaintext}")


def cmd_xor_single_byte(args):
    with open(args.file, "rb") as f:
        data = f.read()

    print(f"Brute forcing single-byte XOR key against {len(data)} bytes...\n")
    candidates = []
    for key in range(256):
        plaintext = bytes(b ^ key for b in data)
        score = score_english(plaintext)
        candidates.append((score, key, plaintext))

    candidates.sort(reverse=True, key=lambda c: c[0])
    print("Top 5 candidates:")
    for score, key, plaintext in candidates[:5]:
        preview = plaintext[:120]
        print(f"  key=0x{key:02x}  score={score:6.2f}  {preview!r}")


def repeating_xor(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ k for b, k in zip(data, cycle(key)))


def cmd_xor_repeating(args):
    with open(args.file, "rb") as f:
        data = f.read()

    crib = args.crib.encode()
    if len(crib) > len(data):
        print("Crib is longer than the ciphertext -- can't recover a key from it.")
        return

    # Recover key bytes by XORing the crib against the start of the
    # ciphertext, then try that key length against the full ciphertext.
    recovered = bytes(c ^ k for c, k in zip(data[:len(crib)], crib))
    print(f"Recovered candidate key ({len(recovered)} bytes): {recovered!r}")

    plaintext = repeating_xor(data, recovered)
    print(f"\nDecrypted with recovered key:\n{plaintext!r}")

    score = score_english(plaintext)
    if score < 0:
        print("\n[!] Low English-likelihood score -- crib may be wrong, "
              "or key length differs from crib length. Try a shorter/"
              "different crib.")


def cmd_decode_chain(args):
    """Attempt common single-layer decodings, then try re-running on the
    result in case of stacked encodings (e.g., Base64 of Hex of ROT13)."""
    current = args.text
    print(f"Starting value: {current!r}\n")

    layers = []
    seen = {current}
    for step in range(args.max_layers):
        decoded, method = try_decode_layer(current)
        if decoded is None:
            break
        if decoded in seen:
            # Reversible transform (e.g. ROT13) looping back to a state
            # we've already visited -- stop instead of oscillating forever.
            break
        seen.add(decoded)
        layers.append((method, decoded))
        print(f"Layer {step + 1} ({method}): {decoded!r}")
        current = decoded

    if not layers:
        print("No recognizable encoding layer found.")
    else:
        print(f"\nFinal result after {len(layers)} layer(s): {current!r}")


def try_decode_layer(text: str):
    """Try, in order: Base64, Hex, ROT13. Return (decoded_str, method) for
    the first one that produces plausible printable output, else (None, None)."""
    # Base64
    try:
        cleaned = text.strip()
        if len(cleaned) % 4 == 0 and all(
            c in (string.ascii_letters + string.digits + "+/=") for c in cleaned
        ):
            decoded_bytes = base64.b64decode(cleaned, validate=True)
            decoded_str = decoded_bytes.decode("ascii")
            if is_plausible(decoded_str):
                return decoded_str, "base64"
    except (binascii.Error, UnicodeDecodeError, ValueError):
        pass

    # Hex
    try:
        cleaned = text.strip().replace(" ", "")
        if all(c in string.hexdigits for c in cleaned) and len(cleaned) % 2 == 0:
            decoded_bytes = bytes.fromhex(cleaned)
            decoded_str = decoded_bytes.decode("ascii")
            if is_plausible(decoded_str):
                return decoded_str, "hex"
    except (ValueError, UnicodeDecodeError):
        pass

    # ROT13
    try:
        decoded_str = codecs.decode(text, "rot_13")
        if decoded_str != text and is_plausible(decoded_str):
            return decoded_str, "rot13"
    except Exception:
        pass

    return None, None


def is_plausible(s: str) -> bool:
    if not s:
        return False
    printable = sum(1 for c in s if c in string.printable)
    return (printable / len(s)) > 0.95


def main():
    parser = argparse.ArgumentParser(description="CTF crypto first-pass helpers.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_caesar = sub.add_parser("caesar", help="Brute force Caesar/ROT cipher")
    p_caesar.add_argument("ciphertext")
    p_caesar.set_defaults(func=cmd_caesar)

    p_xor1 = sub.add_parser("xor-single-byte", help="Brute force single-byte XOR key")
    p_xor1.add_argument("file")
    p_xor1.set_defaults(func=cmd_xor_single_byte)

    p_xorN = sub.add_parser("xor-repeating", help="Recover repeating-key XOR via known-plaintext crib")
    p_xorN.add_argument("file")
    p_xorN.add_argument("--crib", required=True, help="Known/likely plaintext prefix, e.g. 'flag{'")
    p_xorN.set_defaults(func=cmd_xor_repeating)

    p_chain = sub.add_parser("decode-chain", help="Peel back stacked Base64/Hex/ROT13 layers")
    p_chain.add_argument("text")
    p_chain.add_argument("--max-layers", type=int, default=5)
    p_chain.set_defaults(func=cmd_decode_chain)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
