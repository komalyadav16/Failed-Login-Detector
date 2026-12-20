import csv
import ipaddress
from datetime import datetime, timedelta, timezone


def detect_threats(file_path):

    events = []
    invalid_rows = []

    required_columns = {
        "timestamp",
        "username",
        "source_ip",
        "status"
    }

    # STEP 1: Read and validate authentication logs

    with open(file_path, "r", newline="", encoding="utf-8") as file:

        reader = csv.DictReader(file)

        if not reader.fieldnames or not required_columns.issubset(reader.fieldnames):
            raise ValueError("CSV is missing required columns.")

        for line_number, row in enumerate(reader, start=2):

            try:
                timestamp = datetime.fromisoformat(
                    (row.get("timestamp") or "").strip()
                )

                # Standardise timestamps to UTC
                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(tzinfo=timezone.utc)
                else:
                    timestamp = timestamp.astimezone(timezone.utc)

                username = (row.get("username") or "").strip()
                ip = (row.get("source_ip") or "").strip()
                status = (row.get("status") or "").strip().upper()

                if not username:
                    raise ValueError("Username is missing.")

                if not ip:
                    raise ValueError("IP address is missing.")

                ipaddress.ip_address(ip)

                if status not in {"FAILED", "SUCCESS"}:
                    raise ValueError("Invalid login status.")

                events.append({
                    "timestamp": timestamp,
                    "username": username,
                    "ip": ip,
                    "status": status
                })

            except (ValueError, TypeError, AttributeError) as error:
                invalid_rows.append((line_number, str(error)))

    # STEP 2: Display report information

    print("\n=== SECURITY DETECTION REPORT ===")

    print(f"\nValid records: {len(events)}")
    print(f"Invalid records skipped: {len(invalid_rows)}")

    for line_number, error in invalid_rows:
        print(f"Invalid row {line_number}: {error}")

    # STEP 3: Count failed login attempts by IP

    ip_failures = {}

    for event in events:
        if event["status"] == "FAILED":
            ip = event["ip"]
            ip_failures[ip] = ip_failures.get(ip, 0) + 1

    print("\n1. Failed login attempts by IP")

    for ip, count in ip_failures.items():
        print(f"{ip}: {count} failures")

    # STEP 4: Detect brute-force attacks
    # Three or more failures against one account
    # from one IP within five minutes.

    print("\n2. Brute-force detection")

    account_attempts = {}

    for event in events:
        if event["status"] == "FAILED":
            key = (event["ip"], event["username"])

            account_attempts.setdefault(key, []).append(
                event["timestamp"]
            )

    for (ip, username), timestamps in account_attempts.items():

        timestamps.sort()
        detected = False

        for start in timestamps:

            attempts = sum(
                start <= time <= start + timedelta(minutes=5)
                for time in timestamps
            )

            if attempts >= 3:
                print(
                    f"ALERT: Possible brute-force from {ip} "
                    f"against account {username}: {attempts} attempts"
                )

                detected = True
                break

        if not detected:
            print(
                f"No brute-force alert for {ip}, account {username}"
            )

    # STEP 5: Detect password spraying

    print("\n3. Password spraying detection")

    ip_users = {}

    for event in events:
        if event["status"] == "FAILED":

            ip_users.setdefault(event["ip"], set()).add(
                event["username"]
            )

    for ip, users in ip_users.items():

        if len(users) >= 3:
            print(
                f"ALERT: Possible password spraying from {ip} "
                f"against {len(users)} accounts"
            )

        else:
            print(f"No spraying alert for {ip}")

