Failed Login Detector

A Python-based security log analysis tool that identifies suspicious authentication patterns, including brute-force attempts and possible password spraying.

Project Overview

This project analyses authentication logs in CSV format to identify potentially suspicious login activity. It validates log records, detects repeated failed login attempts, and generates a security report.

The project was developed to practise Python programming, security log analysis, input validation, and basic threat detection.

Key Features

- Reads authentication logs from CSV files.
- Counts failed login attempts by source IP address.
- Detects possible brute-force attacks.
- Identifies possible password-spraying activity.
- Validates timestamps, IP addresses, usernames, and login status.
- Skips invalid records and reports them.
- Generates an automated security report.
- Includes automated unit tests using pytest.

Detection Methodology

1. Brute-Force Detection

Flags a possible brute-force attempt when the same account receives three or more failed login attempts from the same IP address within five minutes.

2. Password-Spraying Detection

Flags possible password spraying when one source IP records failed login attempts against three or more different usernames in the dataset.

3. Log Validation

Checks required CSV columns and validates timestamps, IP addresses, usernames, and login statuses before analysing records.

Technologies Used

- Python
- CSV module
- IP address validation ("ipaddress")
- Date and time handling ("datetime")
- Pytest

Project Structure

Failed-Login-Detector/
│
├── data/
│   └── raw_logs/
│       └── auth_logs.csv
│
├── reports/
│   └── security_report.txt
│
├── src/
│   └── detector.py
│
├── tests/
│   └── test_detector.py
│
├── main.py
├── README.md
└── .gitignore

How to Run

1. Clone the repository

git clone https://github.com/komalyadav16/Failed-Login-Detector.git
cd Failed-Login-Detector

2. Install pytest

python -m pip install pytest

3. Run the detector

python main.py

4. Run automated tests

python -m pytest -v

Testing

The project currently includes eight automated tests covering:

- Brute-force detection.
- Password-spraying detection.
- Normal login activity.
- Attempts outside the five-minute detection window.
- Empty log files.
- Invalid IP addresses.
- Invalid timestamps.
- Missing required CSV columns.

All eight tests passed during the development test run.

Limitations

- Uses simulated authentication logs rather than live system logs.
- Detection thresholds are fixed in the current implementation.
- Password-spraying detection considers the complete dataset rather than a defined time window.
- Alerts indicate suspicious patterns and do not prove that an attack occurred.
- This is an offline log-analysis project, not a live monitoring or prevention system.

Future Improvements

- Add time-window-based password-spraying detection.
- Make detection thresholds configurable.
- Add severity levels to security alerts.
- Support additional authentication log formats.
- Develop visual summaries of detected events.

Data Disclaimer

The included authentication records are simulated for educational and testing purposes. They do not contain real user credentials or real-world authentication activity.

Author

Komal Yadav

Aspiring Cybersecurity Professional | Interested in Blue Team Security, SOC Operations, and Threat Detection.
