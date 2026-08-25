"""
IOC Extractor
--------------
Scans a text file (log, report, or email) and extracts common Indicators
of Compromise: IP addresses, domain names, MD5, and SHA256 hashes.

Usage:
    python ioc_extractor.py <input_file>
"""

import re
import sys


def extract_iocs(text: str) -> dict:
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    domain_pattern = r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
    md5_pattern = r'\b[a-fA-F0-9]{32}\b'
    sha256_pattern = r'\b[a-fA-F0-9]{64}\b'

    return {
        "IP Addresses": sorted(set(re.findall(ip_pattern, text))),
        "Domains": sorted(set(re.findall(domain_pattern, text))),
        "MD5 Hashes": sorted(set(re.findall(md5_pattern, text))),
        "SHA256 Hashes": sorted(set(re.findall(sha256_pattern, text))),
    }


def main():
    if len(sys.argv) != 2:
        print("Usage: python ioc_extractor.py <input_file>")
        sys.exit(1)

    file_path = sys.argv[1]

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except FileNotFoundError:
        print(f"Error: File '{file_path}' not found.")
        sys.exit(1)

    results = extract_iocs(content)

    print("\n=== IOC Extraction Results ===\n")
    for category, items in results.items():
        print(f"{category} ({len(items)}):")
        if items:
            for item in items:
                print(f"  - {item}")
        else:
            print("  None found.")
        print()


if __name__ == "__main__":
    main()
