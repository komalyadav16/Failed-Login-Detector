import csv
from src.detector import detect_threats


def create_test_file(path, records):
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow([
            "timestamp", "username", "source_ip", "status"
        ])
        writer.writerows(records)


def test_brute_force_detection(tmp_path, capsys):
    path = tmp_path / "brute.csv"
    records = [
        ["2026-12-20T10:00:00+05:30", "alice", "10.0.0.1", "FAILED"],
        ["2026-12-20T10:01:00+05:30", "alice", "10.0.0.1", "FAILED"],
        ["2026-12-20T10:02:00+05:30", "alice", "10.0.0.1", "FAILED"],
    ]
    create_test_file(path, records)
    detect_threats(path)
    output = capsys.readouterr().out
    assert "Possible brute-force" in output
    assert "alice" in output


def test_password_spraying_detection(tmp_path, capsys):
    path = tmp_path / "spraying.csv"
    records = [
        ["2026-12-20T10:00:00+05:30", "alice", "10.0.0.2", "FAILED"],
        ["2026-12-20T10:01:00+05:30", "bob", "10.0.0.2", "FAILED"],
        ["2026-12-20T10:02:00+05:30", "charlie", "10.0.0.2", "FAILED"],
    ]
    create_test_file(path, records)
    detect_threats(path)
    output = capsys.readouterr().out
    assert "Possible password spraying" in output


def test_normal_login_no_alerts(tmp_path, capsys):
    path = tmp_path / "normal.csv"
    records = [
        ["2026-12-20T10:00:00+05:30", "alice", "10.0.0.5", "SUCCESS"],
        ["2026-12-20T10:01:00+05:30", "bob", "10.0.0.6", "SUCCESS"],
    ]
    create_test_file(path, records)
    detect_threats(path)
    output = capsys.readouterr().out
    assert "ALERT:" not in output


def test_failures_outside_five_minutes_no_brute_force(tmp_path, capsys):
    path = tmp_path / "spread.csv"
    records = [
        ["2026-12-20T10:00:00+05:30", "alice", "10.0.0.7", "FAILED"],
        ["2026-12-20T10:06:00+05:30", "alice", "10.0.0.7", "FAILED"],
        ["2026-12-20T10:12:00+05:30", "alice", "10.0.0.7", "FAILED"],
    ]
    create_test_file(path, records)
    detect_threats(path)
    output = capsys.readouterr().out
    assert "Possible brute-force" not in output


def test_empty_log_file(tmp_path, capsys):
    path = tmp_path / "empty.csv"
    create_test_file(path, [])
    detect_threats(path)
    output = capsys.readouterr().out
    assert "SECURITY DETECTION REPORT" in output
    assert "Possible brute-force" not in output
    assert "Possible password spraying" not in output
def test_invalid_ip_is_skipped(tmp_path, capsys):
    file = tmp_path / "invalid_ip.csv"

    file.write_text(
        "timestamp,username,source_ip,status\n"
        "2026-12-20T10:00:00,komal,not-an-ip,FAILED\n",
        encoding="utf-8"
    )

    detect_threats(str(file))

    output = capsys.readouterr().out
    assert "Invalid records skipped: 1" in output


def test_invalid_timestamp_is_skipped(tmp_path, capsys):
    file = tmp_path / "invalid_time.csv"

    file.write_text(
        "timestamp,username,source_ip,status\n"
        "wrong-date,komal,192.168.1.10,FAILED\n",
        encoding="utf-8"
    )

    detect_threats(str(file))

    output = capsys.readouterr().out
    assert "Invalid records skipped: 1" in output


def test_missing_columns_raises_error(tmp_path):
    file = tmp_path / "missing_columns.csv"

    file.write_text(
        "username,source_ip\n"
        "komal,192.168.1.10\n",
        encoding="utf-8"
    )

    import pytest

    with pytest.raises(ValueError):
        detect_threats(str(file))