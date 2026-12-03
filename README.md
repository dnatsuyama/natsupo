# SSH Log Monitoring and Alerting System

A Python tool that reads OpenSSH authentication logs and reports common attack patterns. It is a static, read-only parser: it analyzes a saved log file and makes no network connections.

## Features

- **Failed login tracking:** counts failed SSH logins per source IP.
- **Brute-force detection:** alerts when one IP reaches a configurable number of failures (default 5).
- **Suspicious usernames:** flags attempts on `root` and on usernames that don't exist. sshd records these as "invalid user."
- **Success after failures:** flags an IP that logs in successfully after several failures (default 3), which may mean a guessed password.
- **Summary report:** prints the event counts, top offending IPs and alerts, and saves them to a text file.

## Requirements

- Python 3.10 or newer (developed with Python 3.13 in a conda environment)
- No third-party packages. The tool uses only the standard library.

## Setup

```bash
git clone https://github.com/dnatsuyama/natsupo.git
cd natsupo
conda create -n sshmon python=3.13   # optional
conda activate sshmon
```

## Data

- `sample_logs/test_auth.log` is a small hand-written log that simulates a brute-force attack, root and invalid-username attempts, and a successful login after failures. Expected results: 13 failed logins, 1 brute-force IP, 4 root attempts, 5 invalid-username attempts and 1 success-after-failure alert.
- For real data, download `OpenSSH_2k.log` from the [Loghub project](https://github.com/logpai/loghub/tree/master/OpenSSH) and place it in `sample_logs/`. The dataset is not included in this repository.

## Usage

```bash
python ssh_log_monitor.py sample_logs/test_auth.log
python ssh_log_monitor.py sample_logs/OpenSSH_2k.log --threshold 10 --top 10 --output loghub_report.txt
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--threshold` | 5 | Failures from one IP that trigger a brute-force alert |
| `--success-after` | 3 | Failures before a success that trigger a compromise alert |
| `--top` | 5 | Number of top offending IPs to list |
| `--output` | report.txt | File the report is saved to |

## Example output

```
EVENT COUNTS
  Failed logins:                13
  Successful logins:            2
  Brute-force alerts (IPs):     1
  Root login attempts:          4
  Invalid username attempts:    5
  Success-after-failure alerts: 1

[ALERT] BRUTE-FORCE DETECTED
  203.0.113.10 - 7 failed logins

[ALERT] POSSIBLE COMPROMISE (success after failures)
  Dec 10 08:10:20  198.51.100.23 logged in as 'alice' after 4 failures
```

## How it works

1. Each line is matched against regular expressions for `Failed password` and `Accepted password/publickey` messages. Other lines are skipped.
2. Only `Failed password` lines count as failures. The extra PAM lines sshd writes for the same attempt are ignored, so no attempt is counted twice.
3. The detection functions run over the parsed events, and `build_report` formats the results.

## Limitations

- Brute-force counts are totals for the whole file, not within a time window.
- Syslog timestamps have no year, so events are processed in file order.
- Only IPv4 addresses are matched.

## AI tool use

Claude and GitHub Copilot helped plan, write and debug this project. All AI-suggested code was reviewed and tested before being kept.
