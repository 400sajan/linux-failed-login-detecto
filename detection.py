#!/usr/bin/env python3

import re
import csv
import time
import argparse
import subprocess
import sys

from pathlib import Path
from collections import defaultdict, deque
from datetime import datetime, timezone


# Detection configuration
THRESHOLD = 5
TIME_WINDOW = 60

# Store failed login attempts
failed_attempts = defaultdict(deque)

# Authentication patterns
PATTERNS = [
    re.compile(
        r"Failed password for (?:invalid user )?(\S+) "
        r"from ([0-9a-fA-F:.]+) port \d+"
    ),
    re.compile(
        r"Failed publickey for (?:invalid user )?(\S+) "
        r"from ([0-9a-fA-F:.]+) port \d+"
    )
]


# Extract username and IP
def detect_failed_login(line):

    for pattern in PATTERNS:

        match = pattern.search(line)

        if match:

            username = match.group(1)
            ip_address = match.group(2)

            return username, ip_address

    return None


# Save security alerts
def save_alert(ip, username, count):

    output = Path("logs/failed_login_alerts.csv")

    output.parent.mkdir(parents=True, exist_ok=True)

    new_file = not output.exists() or output.stat().st_size == 0

    with output.open("a", newline="") as file:

        writer = csv.writer(file)

        if new_file:

            writer.writerow([
                "Timestamp",
                "IP Address",
                "Username",
                "Attempts"
            ])

        writer.writerow([
            datetime.now(timezone.utc).isoformat(),
            ip,
            username,
            count
        ])


# Process authentication records
def process_log(line):

    result = detect_failed_login(line)

    if result is None:
        return

    username, ip = result

    current_time = time.time()

    attempts = failed_attempts[ip]

    attempts.append(current_time)

    # Remove old attempts
    while attempts and current_time - attempts[0] > TIME_WINDOW:

        attempts.popleft()

    count = len(attempts)

    print("\nFAILED LOGIN DETECTED")

    print("Username:", username)
    print("Source IP:", ip)
    print("Attempts:", count)

    # Generate alert
    if count >= THRESHOLD:

        print("\n!!! SECURITY ALERT !!!")

        print("Possible SSH Brute Force Attack")
        print("Source IP:", ip)
        print("Failed Attempts:", count)

        save_alert(ip, username, count)


# Monitor authentication file
def monitor_file(log_file):

    print("Linux Failed Login Detection Started")

    with open(log_file, "r") as file:

        file.seek(0, 2)

        while True:

            line = file.readline()

            if not line:

                time.sleep(0.2)

                continue

            process_log(line)


# Monitor systemd journal
def monitor_journal():

    command = [
        "journalctl",
        "-f",
        "-n", "0",
        "-o", "cat",
        "-u", "ssh",
        "-u", "sshd"
    ]

    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        text=True
    )

    for line in process.stdout:

        process_log(line)


# Main program
def main():

    parser = argparse.ArgumentParser(
        description="Linux Live Failed Login Detection System"
    )

    parser.add_argument(
        "--source",
        choices=["journal", "file"],
        default="journal"
    )

    parser.add_argument(
        "--log-file",
        default="/var/log/auth.log"
    )

    args = parser.parse_args()

    try:

        if args.source == "journal":

            monitor_journal()

        else:

            monitor_file(args.log_file)

    except KeyboardInterrupt:

        print("\nMonitoring stopped.")

    except PermissionError:

        print("Permission denied. Run with sudo.")

    except FileNotFoundError:

        print("Authentication log file not found.")


if __name__ == "__main__":

    main()
