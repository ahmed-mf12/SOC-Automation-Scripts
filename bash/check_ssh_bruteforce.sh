#!/bin/bash
#
# check_ssh_bruteforce.sh
# Scans auth.log for failed SSH login attempts and flags IPs
# exceeding a defined threshold, indicating possible brute force activity.
#
# Usage: ./check_ssh_bruteforce.sh [threshold] [logfile]
# Default threshold: 5, Default logfile: /var/log/auth.log

THRESHOLD="${1:-5}"
LOGFILE="${2:-/var/log/auth.log}"

if [ ! -f "$LOGFILE" ]; then
    echo "Error: Log file '$LOGFILE' not found."
    exit 1
fi

echo "Scanning $LOGFILE for failed SSH attempts (threshold: $THRESHOLD)..."
echo ""

grep "Failed password" "$LOGFILE" \
    | grep -oE "([0-9]{1,3}\.){3}[0-9]{1,3}" \
    | sort \
    | uniq -c \
    | sort -nr \
    | awk -v t="$THRESHOLD" '$1 >= t { printf "IP: %-15s Failed Attempts: %s\n", $2, $1 }'

echo ""
echo "Scan complete."
