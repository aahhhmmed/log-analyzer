"""
Log Analyzer - Security Log Analysis Tool
==========================================
A beginner-to-intermediate cybersecurity project that reads log files,
detects suspicious activity, and generates security reports.

Author: Your Name
Date: 2025
"""

import os
import csv
import re
from datetime import datetime
from collections import defaultdict


# ─────────────────────────────────────────────
# Class: LogEntry
# Represents a single parsed line from a log file
# ─────────────────────────────────────────────
class LogEntry:
    def __init__(self, timestamp, event_type, username, ip_address, raw_line):
        self.timestamp = timestamp      # datetime object
        self.event_type = event_type    # e.g. LOGIN_SUCCESS or LOGIN_FAILED
        self.username = username        # the user who attempted login
        self.ip_address = ip_address    # source IP address
        self.raw_line = raw_line        # original unmodified log line

    def __repr__(self):
        return f"LogEntry({self.timestamp}, {self.event_type}, {self.username}, {self.ip_address})"


# ─────────────────────────────────────────────
# Class: LogParser
# Reads a log file and converts each line into a LogEntry object
# ─────────────────────────────────────────────
class LogParser:
    # Expected log format: YYYY-MM-DD HH:MM:SS EVENT_TYPE username ip_address
    LOG_PATTERN = re.compile(
        r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"   # timestamp
        r"(\w+)\s+"                                       # event type
        r"(\w+)\s+"                                       # username
        r"([\d.]+)"                                       # IP address
    )

    def __init__(self, filepath):
        self.filepath = filepath
        self.entries = []         # successfully parsed entries
        self.invalid_lines = []   # lines that could not be parsed

    def parse(self):
        """
        Reads the log file line by line.
        Valid lines become LogEntry objects.
        Invalid lines are stored separately for reporting.
        """
        if not os.path.exists(self.filepath):
            raise FileNotFoundError(f"Log file not found: {self.filepath}")

        # Only accept .log and .txt files
        ext = os.path.splitext(self.filepath)[1].lower()
        if ext not in [".log", ".txt"]:
            raise ValueError(f"Unsupported file type: {ext}. Use .log or .txt")

        with open(self.filepath, "r", encoding="utf-8") as f:
            for line_number, line in enumerate(f, start=1):
                line = line.strip()
                if not line:
                    continue  # skip empty lines

                match = self.LOG_PATTERN.match(line)
                if match:
                    # Extract each part from the regex match
                    timestamp_str, event_type, username, ip_address = match.groups()

                    # Convert timestamp string to a Python datetime object
                    timestamp = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S")

                    entry = LogEntry(
                        timestamp=timestamp,
                        event_type=event_type.upper(),
                        username=username,
                        ip_address=ip_address,
                        raw_line=line
                    )
                    self.entries.append(entry)
                else:
                    # Line did not match the expected format
                    self.invalid_lines.append((line_number, line))

        return self.entries


# ─────────────────────────────────────────────
# Class: LogAnalyzer
# Analyses parsed log entries for suspicious activity
# ─────────────────────────────────────────────
class LogAnalyzer:
    # An IP is considered suspicious if it has more than this many failed logins
    BRUTE_FORCE_THRESHOLD = 5

    def __init__(self, entries):
        self.entries = entries

        # Counters and data structures built during analysis
        self.total_entries = 0
        self.failed_logins = 0
        self.successful_logins = 0
        self.failed_per_ip = defaultdict(int)    # { ip: count }
        self.failed_per_user = defaultdict(int)  # { username: count }
        self.suspicious_ips = {}                 # { ip: count } above threshold
        self.brute_force_ips = []                # IPs exceeding brute force threshold

    def analyze(self):
        """
        Loops through all log entries and builds the analysis results.
        """
        self.total_entries = len(self.entries)

        for entry in self.entries:
            if entry.event_type == "LOGIN_FAILED":
                self.failed_logins += 1
                self.failed_per_ip[entry.ip_address] += 1
                self.failed_per_user[entry.username] += 1

            elif entry.event_type == "LOGIN_SUCCESS":
                self.successful_logins += 1

        # Identify suspicious IPs: more than 3 failed attempts
        for ip, count in self.failed_per_ip.items():
            if count > 3:
                self.suspicious_ips[ip] = count

        # Identify brute force IPs: exceed the defined threshold
        self.brute_force_ips = [
            ip for ip, count in self.failed_per_ip.items()
            if count >= self.BRUTE_FORCE_THRESHOLD
        ]

        return self

    def get_top_suspicious_ips(self, top_n=10):
        """Returns the top N suspicious IPs sorted by failed login count."""
        return sorted(
            self.suspicious_ips.items(),
            key=lambda x: x[1],
            reverse=True
        )[:top_n]


# ─────────────────────────────────────────────
# Class: ReportGenerator
# Creates text and CSV reports from analysis results
# ─────────────────────────────────────────────
class ReportGenerator:
    def __init__(self, analyzer, parser, reports_dir="reports"):
        self.analyzer = analyzer
        self.parser = parser
        self.reports_dir = reports_dir

        # Create the reports folder if it doesn't exist
        os.makedirs(self.reports_dir, exist_ok=True)

        # Timestamp used in filenames so reports don't overwrite each other
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    def _build_report_text(self):
        """Builds the report as a formatted string."""
        a = self.analyzer
        lines = []

        lines.append("=" * 50)
        lines.append("         LOG ANALYSIS REPORT")
        lines.append(f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("=" * 50)
        lines.append("")

        # ── Summary ──
        lines.append("[ SUMMARY ]")
        lines.append(f"  Total Entries Analyzed : {a.total_entries}")
        lines.append(f"  Failed Logins          : {a.failed_logins}")
        lines.append(f"  Successful Logins      : {a.successful_logins}")
        lines.append(f"  Invalid Log Lines      : {len(self.parser.invalid_lines)}")
        lines.append("")

        # ── Suspicious IPs ──
        lines.append("[ SUSPICIOUS IP ADDRESSES ]")
        top_ips = a.get_top_suspicious_ips()
        if top_ips:
            for ip, count in top_ips:
                marker = " *** BRUTE FORCE ***" if ip in a.brute_force_ips else ""
                lines.append(f"  {ip:<20} {count} failed logins{marker}")
        else:
            lines.append("  None detected.")
        lines.append("")

        # ── Brute Force Attacks ──
        lines.append("[ POTENTIAL BRUTE FORCE ATTACKS ]")
        lines.append(f"  Threshold: >= {a.BRUTE_FORCE_THRESHOLD} failed logins from same IP")
        if a.brute_force_ips:
            for ip in sorted(a.brute_force_ips):
                count = a.failed_per_ip[ip]
                lines.append(f"  {ip:<20} {count} failed logins  [ALERT]")
        else:
            lines.append("  No brute force attacks detected.")
        lines.append("")

        # ── Most Targeted Accounts ──
        lines.append("[ MOST TARGETED ACCOUNTS ]")
        top_users = sorted(a.failed_per_user.items(), key=lambda x: x[1], reverse=True)[:5]
        if top_users:
            for user, count in top_users:
                lines.append(f"  {user:<20} {count} failed attempts")
        else:
            lines.append("  No failed login attempts recorded.")
        lines.append("")

        # ── Invalid Lines ──
        if self.parser.invalid_lines:
            lines.append("[ INVALID / UNPARSEABLE LOG LINES ]")
            for line_num, raw in self.parser.invalid_lines:
                lines.append(f"  Line {line_num}: {raw}")
            lines.append("")

        lines.append("=" * 50)
        lines.append("              END OF REPORT")
        lines.append("=" * 50)

        return "\n".join(lines)

    def print_report(self):
        """Prints the report to the terminal."""
        print(self._build_report_text())

    def save_text_report(self):
        """Saves the report as a .txt file in the reports directory."""
        filename = f"report_{self.timestamp}.txt"
        filepath = os.path.join(self.reports_dir, filename)

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(self._build_report_text())

        print(f"\n[+] Text report saved to: {filepath}")
        return filepath

    def save_csv_report(self):
        """
        Saves suspicious IP data to a CSV file.
        Useful for importing into spreadsheets or SIEM tools.
        """
        filename = f"suspicious_ips_{self.timestamp}.csv"
        filepath = os.path.join(self.reports_dir, filename)

        with open(filepath, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)

            # Write header row
            writer.writerow([
                "IP Address",
                "Failed Logins",
                "Is Brute Force",
                "Risk Level"
            ])

            # Write one row per suspicious IP
            for ip, count in self.analyzer.get_top_suspicious_ips(top_n=100):
                is_brute = ip in self.analyzer.brute_force_ips

                # Assign a simple risk level based on failed login count
                if count >= 10:
                    risk = "HIGH"
                elif count >= 5:
                    risk = "MEDIUM"
                else:
                    risk = "LOW"

                writer.writerow([ip, count, "Yes" if is_brute else "No", risk])

        print(f"[+] CSV report saved to:  {filepath}")
        return filepath


# ─────────────────────────────────────────────
# Main entry point
# ─────────────────────────────────────────────
def main():
    print("\n" + "=" * 50)
    print("       SECURITY LOG ANALYZER")
    print("=" * 50)

    # ── Step 1: Get the log file path from the user ──
    default_log = os.path.join("logs", "sample.log")
    user_input = input(f"\nEnter path to log file (press Enter for default: {default_log}): ").strip()
    log_path = user_input if user_input else default_log

    # ── Step 2: Parse the log file ──
    print(f"\n[*] Parsing log file: {log_path}")
    parser = LogParser(log_path)

    try:
        entries = parser.parse()
    except (FileNotFoundError, ValueError) as e:
        print(f"[ERROR] {e}")
        return

    print(f"[+] Parsed {len(entries)} valid entries.")
    if parser.invalid_lines:
        print(f"[!] Found {len(parser.invalid_lines)} invalid/skipped line(s).")

    # ── Step 3: Analyse the parsed entries ──
    print("[*] Analysing entries for suspicious activity...")
    analyzer = LogAnalyzer(entries)
    analyzer.analyze()
    print("[+] Analysis complete.")

    # ── Step 4: Generate and display the report ──
    reporter = ReportGenerator(analyzer, parser)
    print("\n")
    reporter.print_report()

    # ── Step 5: Save outputs ──
    reporter.save_text_report()
    reporter.save_csv_report()

    print("\n[✓] Done. Check the reports/ folder for saved files.\n")


if __name__ == "__main__":
    main()
