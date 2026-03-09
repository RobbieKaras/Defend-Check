# Defend-Check

**A Linux Defensive Audit & Baseline Monitoring Tool**

DefendCheck is a lightweight, blue-team–focused security tool that performs a defensive audit of a Linux system. It gathers information about system configuration, privileges, network exposure, and authentication activity, then presents the results in a structured report.

The tool also supports **baseline comparison**, allowing defenders to detect security relevant changes over time.

DefendCheck is intended for:
* Learning blue-team / SOC fundamentals
* Endpoint triage and system hardening
* Monitoring configuration drift
* Portfolio demonstration of defensive security skills


## System Requirements

Linux system (tested on Ubuntu/Debian-based distributions)

Python 3.8 or newer

Standard Linux utilities:
- ss (for network inspection)
- ufw or firewalld (for firewall checks)



Some checks require elevated privileges.
 The script runs without sudo, but results are more complete when run as root.


## Setup
**1) Clone or download the project**
```bash
git clone https://github.com/YOUR_USERNAME/defendcheck.git
```
Or donload manually from the repository and place them into a directory.

**2) Verify Python is installed**
```bash
python3 --version
```
You shold see something like
```bash
Python 3.10.x
```
If not, install Python 3.

## Running DefendCheck

**Basic run (no special permissions)**
```bash
python3 defendcheck.py
```
**What this does**
* Runs all checks with whatever access your user has
* Prints a readable summary to the terminal
* Some checks may be **skipped** if permission is not granted

**Use this when**
* You are testing the tool
* You do not want to modify system permissions
* You want a quick overview
 ---
**Summary + JSON report (recommended)**
```bash 
python3 defendcheck.py --summary --json report.json
```
**What this does**
* Prints a human-readable summary
* Saves a full structured report to report.json

**Why JSON matters**
* Easy to save, compare, and automate.
* Can be converted to HTML, dashboards, or other formats later.

## Baseline Mode (Change Detection)
Baseline mode allows the DefendCheck code to detect **what has changed** since you made your baseline use, this baseline use should be when your system is in a known-good state.

**Create a baseline (known-good snapshot)**
```bash
sudo python3 defendcheck.py --summary --save-baseline baseline.json
```
**What this does**
* Saves the current system state as baseline.json.
* This file should represent a "healthy" reference point.

**IMPORTANT**
* If you run the code with sudo, the file will be owned by root.
* In order to view you may want to change ownership.
* When you run replace your username with where it says USER:USER. 
  * Example: USER:USER --> robbi:robbi
```bash
sudo chown USER:USER baseline.json
```
---
**Compare current state to baseline**

```bash
sudo python3 defendcheck.py --summary --baseline baseline.json --json report.json
```
**What this does**
* Runs a fresh scan
* Compares results against the baseline
* Highlights changes such as:
  * Firewall enabled/disabled
  * New privileged users
  * New listening ports
  * Auth log activity changes
  * Risk score changes

This mirrors how real secuirty tools detect configuration drift and persistence.

## Viewing Reports in a Browser (Optional)

DefendChecks outputs JSON by design. JSON can be viewed directly or converted into HTML. 

**View JSON directly**
```bash 
xdg-open report.json
```
---
**Convert JSON to HTML (no code changes)**
* Make sure you run this in the same directory that **report.json** is in
```bash
jq -r '
 "<html><body><h1>DefendCheck Report</h1><pre>" +
 (tojson | .) +
 "</pre></body></html>"
' report.json > report.html

xdg-open report.html
```

This approach reflects real world security workflows where tools will output JSON and then the reporting is handled separatley.

## File Overview

| Month    | Savings |
| -------- | ------- |
| January  | $250    |
| February | $80     |
| March    | $420    |
