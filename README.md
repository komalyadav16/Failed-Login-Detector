# Failed Login Detector

## Project Overview
A Python-based cybersecurity tool designed to
analyse authentication logs and identify
suspicious login activities.

## Features
- Failed login attempt counting by IP address.
- Brute-force attack detection.
- Password spraying detection.
- Invalid log record handling.
- Automated security report generation.
- Automated unit testing using pytest.

## Technologies Used
- Python
- CSV
- Datetime
- Pytest

## Project Structure

Failed-Login-Detector/
- data/raw_logs/
- reports/
- src/
  - detector.py
- tests/
  - test_detector.py
- main.py
- README.md

## How to Run

1. Install Python.
2. Install pytest:

   pip install pytest

3. Run the detector:

   python main.py

4. Run tests:

   python -m pytest -v

## Output
The program generates a security report
containing detected suspicious login patterns.

## Limitations
This is a log-analysis project using sample
authentication data. It is not a live
network monitoring system.