# 🔍 Log Analyzer — Security Log Analysis Tool

A Python cybersecurity tool that reads server log files, detects suspicious activity, identifies brute-force attacks, and generates detailed security reports.

Built as a portfolio project for Computer Science students interested in cybersecurity.

---

## Features

- Parses `.log` and `.txt` log files
- Detects failed and successful login attempts
- Counts failed logins per IP address
- Flags suspicious IPs (more than 3 failed attempts)
- Detects potential brute-force attacks (5+ failed attempts from one IP)
- Identifies most targeted user accounts
- Handles invalid/malformed log lines gracefully
- Saves timestamped `.txt` reports
- Exports suspicious IP data to `.csv`

---

## Project Structure

```
LogAnalyzer/
│
├── logs/
│   └── sample.log          # Sample log file for testing
│
├── reports/                # Auto-generated reports saved here
│
├── screenshots/            # Add your screenshots here
│
├── analyzer.py             # Main source code
├── requirements.txt        # Dependencies (standard library only)
├── sample_output.txt       # Example terminal output
└── README.md               # This file
```

---

## Installation

No external packages required. Uses Python standard library only.

**Requirements:** Python 3.8 or higher

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/log-analyzer.git
cd log-analyzer

# Verify Python version
python --version
```

---

## Usage

```bash
python analyzer.py
```

You will be prompted to enter a log file path. Press **Enter** to use the default `logs/sample.log`.

```
Enter path to log file (press Enter for default: logs/sample.log):
```

Reports are automatically saved in the `reports/` folder with timestamps.

---

## Log File Format

Each line in your log file must follow this format:

```
YYYY-MM-DD HH:MM:SS EVENT_TYPE username ip_address
```

**Example:**
```
2025-01-01 10:00:00 LOGIN_SUCCESS admin 10.0.0.1
2025-01-01 10:01:00 LOGIN_FAILED  user1 192.168.1.15
```

Supported event types: `LOGIN_SUCCESS`, `LOGIN_FAILED`  
Lines that don't match this format are flagged as invalid and skipped.

---

## Example Output

```
==================================================
         LOG ANALYSIS REPORT
  Generated: 2025-01-01 09:00:00
==================================================

[ SUMMARY ]
  Total Entries Analyzed : 60
  Failed Logins          : 45
  Successful Logins      : 15
  Invalid Log Lines      : 1

[ SUSPICIOUS IP ADDRESSES ]
  192.168.1.15    12 failed logins *** BRUTE FORCE ***
  10.0.0.5        10 failed logins *** BRUTE FORCE ***
  203.0.113.42     9 failed logins *** BRUTE FORCE ***

[ POTENTIAL BRUTE FORCE ATTACKS ]
  Threshold: >= 5 failed logins from same IP
  192.168.1.15    12 failed logins  [ALERT]
  10.0.0.5        10 failed logins  [ALERT]
==================================================
```

See [`sample_output.txt`](sample_output.txt) for the full example.

---

## Screenshots

> Add screenshots of your terminal output here after running the tool.

```
screenshots/
└── terminal_output.png
```

---

## How It Works

| Class | Responsibility |
|---|---|
| `LogEntry` | Represents one parsed line from the log file |
| `LogParser` | Reads the file and converts lines into `LogEntry` objects using regex |
| `LogAnalyzer` | Processes entries to count failures, flag IPs, detect brute force |
| `ReportGenerator` | Formats and saves `.txt` and `.csv` output files |

---

## Future Improvements

- [ ] Visualize attack data with matplotlib charts
- [ ] Add geolocation lookup for suspicious IPs
- [ ] Support more log formats (Apache, SSH, Windows Event Log)
- [ ] Send email alerts when brute force is detected
- [ ] Build a simple web dashboard with Flask
- [ ] Add unit tests with `unittest`

---

## License

MIT — free to use and modify.

---

> Built as a cybersecurity learning project. Suitable for CS student portfolios and internship applications.
