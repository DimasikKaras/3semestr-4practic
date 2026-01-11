import socket
import json
import time
import os
from datetime import datetime, timedelta, UTC
from collections import defaultdict


HOST = "127.0.0.1"
PORT = 8080
DATABASE = "security"
COLLECTION = "security_events"
INTERVAL = 10
REQUEST_LIMIT = 3000
TIMEOUT = 20


DATA_DIR = "data"
os.makedirs(DATA_DIR, exist_ok=True)


AGENTS_FILE = os.path.join(DATA_DIR, "agents_top.json")
AUTHS_FILE = os.path.join(DATA_DIR, "last_auths.json")
HOSTS_FILE = os.path.join(DATA_DIR, "hosts_stats.json")
EVENT_TYPES_FILE = os.path.join(DATA_DIR, "event_types_stats.json")
SEVERITY_FILE = os.path.join(DATA_DIR, "severity_stats.json")
TOP_USERS_FILE = os.path.join(DATA_DIR, "top_users_stats.json")
TOP_PROCESSES_FILE = os.path.join(DATA_DIR, "top_processes_stats.json")
EVENTS_BY_HOUR_FILE = os.path.join(DATA_DIR, "events_by_hour.json")


def fetch_all_data():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(TIMEOUT)
        s.connect((HOST, PORT))

        since = (datetime.now(UTC) - timedelta(hours=48)).isoformat() + "Z"
        request = {
            "database": DATABASE,
            "collection": COLLECTION,
            "operation": "find",
            "query": {"timestamp": {"$gt": since}},
            "limit": REQUEST_LIMIT
        }

        s.sendall(json.dumps(request).encode('utf-8'))

        response_data = b""
        start_time = time.time()
        while time.time() - start_time < TIMEOUT * 2:
            try:
                chunk = s.recv(16384)
                if not chunk:
                    break
                response_data += chunk
            except socket.timeout:
                continue

        s.close()

        if not response_data:
            return {"error": "no response from server"}

        try:
            result = json.loads(response_data.decode('utf-8'))
        except json.JSONDecodeError:
            return {"error": "invalid JSON from server"}

        if "data" not in result:
            return {"error": result.get("message", "no data field")}

        return {
            "events": result.get("data", []),
            "total_returned": len(result.get("data", [])),
            "update_time": datetime.now(UTC).isoformat()
        }

    except Exception as e:
        return {"error": f"connection error: {str(e)}"}


# 1 Активные агенты
def process_agents_data(events):
    agents = defaultdict(lambda: {"count": 0, "last_ts": "1970-01-01T00:00:00"})
    for doc in events:
        aid = doc.get("agent_id")
        ts = doc.get("timestamp")
        if aid and ts:
            agents[aid]["count"] += 1
            if ts > agents[aid]["last_ts"]:
                agents[aid]["last_ts"] = ts

    sorted_agents = dict(sorted(agents.items(), key=lambda x: x[1]["last_ts"], reverse=True))
    return {
        "update_time": datetime.now(UTC).isoformat(),
        "unique_agents": len(agents),
        "agents": sorted_agents
    }


# 2 Последние 10 аутентификаций
def process_auth_data(events):
    auths = [doc for doc in events if doc.get("event_type") == "privilege_escalation"]
    auths.sort(key=lambda d: d.get("timestamp", ""), reverse=True)
    top10 = auths[:10]

    formatted = []
    for doc in top10:
        raw = doc.get("raw_log", "").lower()
        status = "success" if "session opened" in raw else "error"
        formatted.append({
            "timestamp": doc.get("timestamp"),
            "user": doc.get("user", "N/A"),
            "hostname": doc.get("hostname", "N/A"),
            "status": status,
            "raw_log": (doc.get("raw_log", "")[:120] + "...")
        })

    return {"update_time": datetime.now(UTC).isoformat(), "last_auths": formatted}


# 3 Активные хосты за сутки
def process_hosts_data(events):
    today_start = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    day_start_iso = today_start.isoformat() + "Z"

    hosts = defaultdict(int)
    for doc in events:
        ts = doc.get("timestamp")
        hostname = doc.get("hostname")
        if hostname and ts and ts >= day_start_iso:
            hosts[hostname] += 1

    sorted_hosts = dict(sorted(hosts.items(), key=lambda x: x[1], reverse=True))
    return {
        "update_time": datetime.now(UTC).isoformat(),
        "period": "last_24_hours",
        "total_events_today": sum(hosts.values()),
        "hosts": sorted_hosts
    }


# 4 Топ событий по типу
def process_event_types_data(events):
    today_start = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    day_start_iso = today_start.isoformat() + "Z"

    types_count = defaultdict(int)
    for doc in events:
        ts = doc.get("timestamp")
        etype = doc.get("event_type")
        if ts and etype and ts >= day_start_iso:
            types_count[etype] += 1

    sorted_types = dict(sorted(types_count.items(), key=lambda x: x[1], reverse=True))
    return {
        "update_time": datetime.now(UTC).isoformat(),
        "period": "last_24_hours",
        "total_events_today": sum(types_count.values()),
        "event_types": sorted_types,
        "chart_data": {"labels": list(sorted_types.keys()), "values": list(sorted_types.values())}
    }


# 5 События по severity
def process_severity_data(events):
    today_start = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    day_start_iso = today_start.isoformat() + "Z"

    severity_count = defaultdict(int)
    for doc in events:
        ts = doc.get("timestamp")
        severity = doc.get("severity", "unknown")
        if ts and ts >= day_start_iso:
            severity_count[severity] += 1

    sorted_severity = dict(sorted(severity_count.items(), key=lambda x: x[1], reverse=True))
    return {
        "update_time": datetime.now(UTC).isoformat(),
        "period": "last_24_hours",
        "total_events_today": sum(severity_count.values()),
        "severity_levels": sorted_severity,
        "chart_data": {"labels": list(sorted_severity.keys()), "values": list(sorted_severity.values())}
    }


# 6 Топ пользователей
def process_top_users_data(events):
    today_start = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    day_start_iso = today_start.isoformat() + "Z"

    users_count = defaultdict(int)
    for doc in events:
        ts = doc.get("timestamp")
        user = doc.get("user")
        if ts and user and ts >= day_start_iso:
            users_count[user] += 1

    sorted_users = dict(sorted(users_count.items(), key=lambda x: x[1], reverse=True))
    top_10 = dict(list(sorted_users.items())[:10])
    return {
        "update_time": datetime.now(UTC).isoformat(),
        "period": "last_24_hours",
        "total_events_today": sum(users_count.values()),
        "total_active_users": len(users_count),
        "top_users": top_10,
        "all_users": sorted_users
    }


# 7 Топ процессов
def process_top_processes_data(events):
    today_start = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    day_start_iso = today_start.isoformat() + "Z"

    processes_count = defaultdict(int)
    for doc in events:
        ts = doc.get("timestamp")
        process = doc.get("process")
        if ts and process and ts >= day_start_iso:
            processes_count[process] += 1

    sorted_processes = dict(sorted(processes_count.items(), key=lambda x: x[1], reverse=True))
    top_10 = dict(list(sorted_processes.items())[:10])
    return {
        "update_time": datetime.now(UTC).isoformat(),
        "period": "last_24_hours",
        "total_events_today": sum(processes_count.values()),
        "total_processes": len(processes_count),
        "top_processes": top_10,
        "all_processes": sorted_processes
    }


# 8 События по часам
def process_events_by_hour_data(events):
    hours_count = [0] * 24
    today_start = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)

    for doc in events:
        ts_str = doc.get("timestamp")
        if not ts_str:
            continue
        try:
            ts = datetime.fromisoformat(ts_str.rstrip('Z')).replace(tzinfo=UTC)
            if ts >= today_start:
                hours_count[ts.hour] += 1
        except:
            continue

    labels = [f"{h:02d}:00" for h in range(24)]
    return {
        "update_time": datetime.now(UTC).isoformat(),
        "period": "last_24_hours",
        "total_events_today": sum(hours_count),
        "chart_data": {"labels": labels, "values": hours_count}
    }


def save_json(data, filename):
    """Сохранение JSON с красивым форматированием"""
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=4)


if __name__ == "__main__":
    print("SIEM Кэш-скрипт запущен — генерируются все 8 виджетов")
    print(f"JSON-файлы сохраняются в папку: {DATA_DIR}")
    print(f"Обновление каждые {INTERVAL} секунд\n")

    try:
        while True:
            print(f"[{datetime.now():%H:%M:%S}] Запрос к БД...", end=" ")
            result = fetch_all_data()

            if "error" in result:
                print(f"ОШИБКА: {result['error']}")
            else:
                events = result["events"]
                print(f"получено {len(events)} событий")

                save_json(process_agents_data(events), AGENTS_FILE)
                save_json(process_auth_data(events), AUTHS_FILE)
                save_json(process_hosts_data(events), HOSTS_FILE)
                save_json(process_event_types_data(events), EVENT_TYPES_FILE)
                save_json(process_severity_data(events), SEVERITY_FILE)
                save_json(process_top_users_data(events), TOP_USERS_FILE)
                save_json(process_top_processes_data(events), TOP_PROCESSES_FILE)
                save_json(process_events_by_hour_data(events), EVENTS_BY_HOUR_FILE)

            time.sleep(INTERVAL)

    except KeyboardInterrupt:
        print("\nСкрипт остановлен пользователем. Данные сохранены.")