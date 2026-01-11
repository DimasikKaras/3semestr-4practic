import os
import json
import time
import socket
import re
import yaml
import subprocess
from datetime import datetime, timezone
from collections import deque

# конфиг
try:
    with open("config.yaml", "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)
except FileNotFoundError:
    print("Ошибка: config.yaml не найден!")
    exit(1)

SERVER_HOST = config["server"]["host"]
SERVER_PORT = config["server"]["port"]
AGENT_ID = config["logging"]["agent_id"]
SEND_INTERVAL = config.get("send_interval", 30)
BATCH_SIZE = config.get("batch_size", 100)

# Файлы состояния
LAST_TIME_FILE = "last_journal_time.json"
BUFFER_FILE = "buffer.json"

buffer = deque(maxlen=10000)

# Загружаем последнее время, с которого читали journal
last_time = datetime.now(timezone.utc).isoformat()
if os.path.exists(LAST_TIME_FILE):
    try:
        with open(LAST_TIME_FILE, "r") as f:
            last_time = json.load(f).get("last_time", last_time)
    except:
        pass

if os.path.exists(BUFFER_FILE):
    try:
        with open(BUFFER_FILE, "r") as f:
            buffer.extend(json.load(f))
    except:
        pass

def save_state():
    try:
        with open(LAST_TIME_FILE, "w") as f:
            json.dump({"last_time": last_time}, f)
        with open(BUFFER_FILE, "w") as f:
            json.dump(list(buffer), f)
    except Exception as e:
        print(f"Ошибка сохранения: {e}")


def parse_journal_line(line: str) -> dict | None:
    line = line.strip()
    if not line:
        return None

    safe_raw_log = line.encode('utf-8', errors='ignore').decode('utf-8')


    try:
        parts = line.split(' ', 5)
        if len(parts) >= 5:
            month_day_time = ' '.join(parts[:3])
            current_year = datetime.now().year
            time_str = f"{current_year} {month_day_time}"
            local_dt = datetime.strptime(time_str, "%Y %b %d %H:%M:%S")
            event_time = local_dt.astimezone(timezone.utc).isoformat(timespec='seconds') + "Z"
        else:
            event_time = datetime.now(timezone.utc).isoformat(timespec='seconds') + "Z"
    except Exception:
        event_time = datetime.now(timezone.utc).isoformat(timespec='seconds') + "Z"

    event = {
        "timestamp": event_time,
        "hostname": socket.gethostname(),
        "agent_id": AGENT_ID,
        "source": "journald",
        "raw_log": safe_raw_log,
        "event_type": "unknown",
        "severity": "low"
    }

    # === HIGH: sudo success ===
    if "pam_unix(sudo:session): session opened" in line:
        event["event_type"] = "privilege_escalation"
        event["severity"] = "high"
        event["process"] = "sudo"
        m = re.search(r'user root.*by \(([^)]+)\)', line)
        if m:
            event["user"] = m.group(1)
        return event

    if "COMMAND=" in line and "sudo[" in line:
        event["event_type"] = "command_exec"
        event["severity"] = "high"
        event["process"] = "sudo"
        m = re.search(r'COMMAND=(.+)', line)
        if m:
            event["command"] = m.group(1).strip()
        m = re.search(r'sudo\[\d+\]:\s*([^:]+)', line)
        if m:
            event["user"] = m.group(1).strip()
        return event

    # === MEDIUM: неудачная аутентификация (sudo или SSH) ===
    if "pam_unix(sudo:auth): authentication failure" in line or "authentication failure" in line:
        event["event_type"] = "auth_failure"
        event["severity"] = "medium"
        event["process"] = "sudo"
        m = re.search(r'user=([^\s]+)', line)
        if m:
            event["user"] = m.group(1)
        return event

    # === LOW: успешный SSH-вход ===
    if "sshd" in line and ("Accepted password" in line or "Accepted publickey" in line):
        event["event_type"] = "user_login"
        event["severity"] = "low"
        event["process"] = "sshd"
        m = re.search(r'for ([^\s]+) from', line)
        if m:
            event["user"] = m.group(1)
        m = re.search(r'from ([^\s]+) port', line)
        if m:
            event["source_ip"] = m.group(1)
        return event

    # === Игнорируем весь мусор ===
    return None

def read_journal():
    global last_time
    try:
        cmd = [
            "journalctl",
            "--since", last_time,
            "--no-pager",
            "-o", "short-iso"
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        
        lines = result.stdout.strip().splitlines()
        new_last_time = last_time

        for line in lines:
            if not line:
                continue
            # Обновляем время (берём из строки journal)
            try:
                time_part = line.split()[0] + "T" + line.split()[1].split('.')[0] + "Z"
                msg_time = datetime.fromisoformat(time_part.replace(" ", "T")).astimezone(timezone.utc).isoformat()
                if msg_time > new_last_time:
                    new_last_time = msg_time
            except:
                pass

            event = parse_journal_line(line)
            if event:
                print(f"[+] Новое событие: {event['event_type']} | {event.get('command', event.get('user', ''))}")
                buffer.append(event)

        if new_last_time > last_time:
            last_time = new_last_time

    except Exception as e:
        print(f"Ошибка чтения journal: {e}")


# отправка батчей на 
def send_batch():
    if len(buffer) == 0:
        return

    events_to_send = [buffer.popleft() for _ in range(min(BATCH_SIZE, len(buffer)))]

    payload = {
        "agent_id": AGENT_ID,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "events": events_to_send
    }

    data = json.dumps(payload).encode("utf-8") + b"\n"

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10)
        sock.connect((SERVER_HOST, SERVER_PORT))
        sock.sendall(data)
        sock.close()
        print(f"[{datetime.now()}] Отправлено {len(events_to_send)} событий")
    except Exception as e:
        print(f"[{datetime.now()}] Ошибка отправки: {e}")
        buffer.extendleft(reversed(events_to_send))
    finally:
        save_state()


if __name__ == "__main__":
    print("=== SIEM Agent (journald) запущен ===")
    print(f"Агент: {AGENT_ID} → {SERVER_HOST}:{SERVER_PORT}")

    last_send = time.time()

    try:
        while True:
            read_journal()

            if (time.time() - last_send >= SEND_INTERVAL) or (len(buffer) >= BATCH_SIZE):
                send_batch()
                last_send = time.time()

            save_state()
            time.sleep(2)

    except KeyboardInterrupt:
        print("\nОстановка...")
        save_state()
        print("Готово!")

