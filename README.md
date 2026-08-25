# SOC-Automation-Scripts

A collection of scripts for common SOC analyst tasks, including log analysis, IOC extraction, and brute force detection.

## Purpose

These scripts automate repetitive SOC workflows I've studied and practiced during my Blue Team / SOC Analyst training — reducing manual analysis time when investigating logs and identifying indicators of compromise.

## Scripts

| Script | Language | Purpose |
|---|---|---|
| [ioc_extractor.py](python/ioc_extractor.py) | Python | Extracts IPs, domains, MD5 and SHA256 hashes from any text file (logs, reports, threat intel) |
| [Analyze-FailedLogins.ps1](powershell/Analyze-FailedLogins.ps1) | PowerShell | Analyzes Windows Security Event Log (Event ID 4625) for repeated failed logons, flagging possible brute force attempts |
| [check_ssh_bruteforce.sh](bash/check_ssh_bruteforce.sh) | Bash | Scans Linux auth.log for failed SSH attempts and flags IPs exceeding a defined threshold |

## Usage

Each script includes usage instructions in its header comments. General examples:

```bash
python python/ioc_extractor.py sample_log.txt
```

```powershell
.\powershell\Analyze-FailedLogins.ps1 -Threshold 5 -Hours 24
```

```bash
./bash/check_ssh_bruteforce.sh 5 /var/log/auth.log
```

## Status

Actively growing collection, updated as I learn new automation techniques during my SOC training.
