from src.detector import detect_threats
from contextlib import redirect_stdout

file_path = "data/raw_logs/auth_logs.csv"

with open("reports/security_report.txt", "w", encoding="utf-8") as report:
    with redirect_stdout(report):
        detect_threats(file_path)

print("Security report generated successfully!")
print("Check the reports folder.")