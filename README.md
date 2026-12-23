# Identity Threat Investigation Lab

A Python-based identity threat detection and investigation lab demonstrating practical SOC Analyst L1 skills.

This project analyzes synthetic identity events across Entra ID, Active Directory, and Microsoft 365. It detects suspicious authentication and privilege-related activity, correlates findings into investigation cases, maps supported detections to MITRE ATT&CK, and generates structured JSON investigation reports.

> **Data notice:** All events are synthetic simulations. This project does not connect to live Microsoft tenants or represent real security incidents.

## Project Objectives

- Analyze identity-related security events.
- Detect suspicious authentication patterns.
- Identify potentially unauthorized privilege changes.
- Correlate related alerts into investigation cases.
- Map supported findings to MITRE ATT&CK.
- Generate structured investigation reports.
- Validate detection logic with automated unit tests.

## Architecture

```text
Synthetic Identity Events
          |
          v
     Event Loader
          |
          v
    Detection Engine
          |
          v
   Alert Correlation
          |
          v
   MITRE ATT&CK Mapping
          |
          v
 Investigation Reports
          |
          v
       JSON Output


## Detection Rules

| Rule ID | Detection | Severity |
|---|---|---|
| ID-001 | Multiple failed sign-ins from the same user and IP within 10 minutes | MEDIUM |
| ID-002 | Successful sign-in following repeated failures | HIGH |
| ID-003 | Privileged group membership change | CRITICAL |
| ID-004 | Microsoft 365 admin activity from an unknown location | HIGH |

Detection results are investigation leads, not proof of compromise.

## Investigation and Correlation

The correlation engine groups related findings using user identity, source IP, and a configurable time window.

Each investigation case includes severity, detection rule IDs, evidence event IDs, timestamps, and an initial OPEN status.

## MITRE ATT&CK Mapping

| Detection | Technique | Confidence |
|---|---|---|
| ID-001 | T1110 - Brute Force | LOW |
| ID-002 | T1078 - Valid Accounts | LOW |
| ID-003 | T1098 - Account Manipulation | MEDIUM |
| ID-004 | Unmapped | NONE |

Mappings include rationale and confidence levels. ID-004 remains unmapped because the available evidence is insufficient to assign a reliable technique.

## Investigation Reports

Three JSON reports are generated in the reports/ directory.

| Case ID | Account | Severity |
|---|---|---|
| IDENTITY-0001 | finance.user@corp.example | HIGH |
| IDENTITY-0002 | temp.admin | CRITICAL |
| IDENTITY-0003 | admin@corp.example | HIGH |

Each report includes case details, supporting evidence, MITRE mappings, investigation assessment, recommendations, and synthetic data classification.

## Technology Stack

- Python
- JSON
- Python unittest
- Git and GitHub
- MITRE ATT&CK
- macOS Terminal

No third-party Python runtime dependencies are required.

## Project Structure

```text
Identity-Threat-Investigation-Lab/
├── data/raw/identity_events.json
├── reports/
│   ├── IDENTITY-0001.json
│   ├── IDENTITY-0002.json
│   └── IDENTITY-0003.json
├── src/identity_lab/
│   ├── __init__.py
│   ├── event_loader.py
│   ├── detector.py
│   ├── correlator.py
│   ├── mitre_mapping.py
│   └── report_generator.py
├── tests/
│   ├── test_detector.py
│   ├── test_detection_windows.py
│   ├── test_detection_edge_cases.py
│   ├── test_correlator.py
│   ├── test_correlation_windows.py
│   ├── test_mitre_mapping.py
│   └── test_report_generator.py
├── docs/
├── pyproject.toml
└── README.md

## Screenshots & Evidence

### Investigation Case Correlation

Three identity investigation cases grouped by user, source IP, severity, and detection findings.

![Case Correlation](docs/screenshots/05-case-correlation.png)

### Generated Investigation Reports

Verification of all three generated investigation reports, including detection rules and MITRE ATT&CK mappings.

![All Investigation Reports](docs/screenshots/07-all-investigation-reports.png)

### Critical Identity Investigation

A critical privileged-group membership change investigation involving the synthetic account `temp.admin`.

![Critical Case Report](docs/screenshots/08-critical-case-report.png)

### Automated Testing

The complete project test suite with 30 passing automated tests.

![Automated Test Results](docs/screenshots/12-full-test-suite.png)


## Interactive SOC Investigation Dashboard

Streamlit dashboard for investigating synthetic identity events.

### Features
- Security overview and event metrics
- Detection alerts and severity filtering
- Investigation case review
- MITRE ATT&CK mapping
- JSON report viewer and downloads

### Run Locally

    git clone https://github.com/shivling-jangam/Identity-Threat-Investigation-Lab.git
    cd Identity-Threat-Investigation-Lab
    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    streamlit run app.py

### Deployment
**Live Dashboard:** https://identity-threat-investigation-lab-3msgrjp6ayzbyoo2aajp3o.streamlit.app

### Data and Security Notice
All events are synthetic training data. No live Microsoft tenant is connected.


## Author

**Shivling Jangam**  
B.Tech AI & ML Student | Aspiring SOC Analyst

- GitHub: [shivling-jangam](https://github.com/shivling-jangam)
- LinkedIn: [Shivling Jangam](https://www.linkedin.com/in/shivling-jangam-55a37a415/)
