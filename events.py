import socket
import json
import time
import os
from datetime import datetime


HOST = "127.0.0.1"
PORT = 8080
DATABASE = "security"
COLLECTION = "security_events"
INTERVAL = 10
TIMEOUT = 20

DATA_DIR = "data"
os.makedirs(DATA_DIR, exist_ok=True)
ALL_EVENTS_FILE = os.path.join(DATA_DIR, "all_events.json")

def fetch_all_events():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(TIMEOUT)
        s.connect((HOST, PORT))

        request = {
            "database": DATABASE,
            "collection": COLLECTION,
            "operation": "find",
            "query": {}  # все документы
        }

        s.sendall(json.dumps(request).encode('utf-8'))

        response_data = b""
        start_time = time.time()
        while time.time() - start_time < TIMEOUT:
            try:
                chunk = s.recv(8192)
                if not chunk:
                    break
                response_data += chunk
            except socket.timeout:
                continue
            except:
                break

        s.close()

        if not response_data:
            return {"error": "no response from server", "events": []}

        try:
            result = json.loads(response_data.decode('utf-8'))
        except json.JSONDecodeError as e:
            return {"error": f"invalid JSON: {str(e)}", "events": []}

        if "data" not in result:
            return {"error": result.get("message", "no data field"), "events": []}

        events = result.get("data", [])

        events.sort(key=lambda x: x.get("timestamp", ""), reverse=True)

        return {
            "update_time": datetime.now().isoformat(),
            "total_events": len(events),
            "events": events
        }

    except socket.timeout:
        return {"error": "connection timed out", "events": []}
    except Exception as e:
        return {"error": f"exception: {str(e)}", "events": []}


def save_events(data):
    with open(ALL_EVENTS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=4)


if __name__ == "__main__":
    print("Кэш-скрипт для /events запущен")
    print(f"Сохраняет в: {ALL_EVENTS_FILE}")
    print(f"Обновление каждые {INTERVAL} сек\n")

    try:
        while True:
            print(f"[{datetime.now():%H:%M:%S}] Запрос всех событий...", end=" ")
            data = fetch_all_events()

            if "error" in data:
                print(f"ОШИБКА: {data['error']}")
            else:
                print(f"успешно: {data['total_events']} событий")

            save_events(data)
            time.sleep(INTERVAL)

    except KeyboardInterrupt:
        print("\nОстановлено")