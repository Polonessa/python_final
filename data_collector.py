
import json
import ipaddress
import requests
import time
from pathlib import Path


VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/ip_addresses"


def load_suricata_logs(log_path):
    """
    Загружает события Suricata из JSON-файла.

    Поддерживаемые форматы:
    1. JSON-массив объектов.
    2. JSON Lines (JSONL) — одно событие на строку.

    Args:
        log_path (str): Путь к файлу с логами Suricata.

    Returns:
        list: Список событий Suricata.
    """

    log_path = Path(log_path)

    if not log_path.exists():
        raise FileNotFoundError(f"Файл не найден: {log_path}")

    if not log_path.is_file():
        raise ValueError(f"Указанный путь не является файлом: {log_path}")

    with open(log_path, "r", encoding="utf-8") as file:
        content = file.read().strip()

    if not content:
        return []

    # Сначала пробуем прочитать файл как обычный JSON.
    try:
        data = json.loads(content)

        if isinstance(data, dict):
            return [data]

        if isinstance(data, list):
            return data

        raise ValueError("JSON должен содержать объект или массив событий.")

    except json.JSONDecodeError:
        pass

    # Если это не обычный JSON, пробуем формат JSON Lines.
    events = []

    for line_number, line in enumerate(content.splitlines(), start=1):
        if not line.strip():
            continue

        try:
            event = json.loads(line)
            events.append(event)

        except json.JSONDecodeError as error:
            raise ValueError(
                f"Ошибка чтения JSON в строке {line_number}: {error}"
            )

    return events


def extract_suspicious_ips(events):
    """
    Извлекает уникальные публичные IP-адреса
    из событий Suricata, содержащих alert.

    Args:
        events (list): Список событий Suricata.

    Returns:
        list: Список подозрительных IP-адресов.
    """

    suspicious_ips = set()

    for event in events:

        # Нас интересуют только события типа alert.
        if event.get("event_type") != "alert":
            continue

        # Проверяем адреса источника и назначения.
        for field in ("src_ip", "dest_ip"):

            ip = event.get(field)

            if not ip:
                continue

            try:
                ip_address = ipaddress.ip_address(ip)

                # VirusTotal имеет смысл проверять
                # по публичным IP-адресам.
                if ip_address.is_global:
                    suspicious_ips.add(str(ip_address))

            except ValueError:
                continue

    return sorted(suspicious_ips)


def check_ip_virustotal(ip, api_key):
    """
    Проверяет один IP-адрес через VirusTotal API.

    Args:
        ip (str): Проверяемый IP-адрес.
        api_key (str): API-ключ VirusTotal.

    Returns:
        dict: Результат проверки IP-адреса.
    """

    url = f"{VIRUSTOTAL_API_URL}/{ip}"

    headers = {
        "x-apikey": api_key
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=15
        )

        response.raise_for_status()

        data = response.json()

        attributes = data["data"]["attributes"]
        stats = attributes.get("last_analysis_stats", {})

        return {
            "ip": ip,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "country": attributes.get("country", "Unknown"),
            "as_owner": attributes.get("as_owner", "Unknown"),
            "reputation": attributes.get("reputation", 0),
            "status": "success"
        }

    except requests.exceptions.HTTPError as error:

        return {
            "ip": ip,
            "status": "error",
            "message": f"HTTP error: {error}",
            "http_status": (
                error.response.status_code
                if error.response is not None
                else None
                )
        }

    except requests.exceptions.RequestException as error:

        return {
            "ip": ip,
            "status": "error",
            "message": f"Request error: {error}"
        }

    except (KeyError, ValueError) as error:

        return {
            "ip": ip,
            "status": "error",
            "message": f"Invalid API response: {error}"
        }



def check_ips_virustotal(ips, api_key):
    """
    Проверяет несколько IP-адресов через VirusTotal API.

    Между запросами выдерживается пауза 15 секунд.

    Args:
        ips (list): Список IP-адресов.
        api_key (str): API-ключ VirusTotal.

    Returns:
        list: Список результатов проверки.
    """

    results = []

    for index, ip in enumerate(ips):

        print(f"\nПроверка IP: {ip}")

        result = check_ip_virustotal(ip, api_key)

        results.append(result)

        # Делаем паузу перед следующим запросом.
        if index < len(ips) - 1:
            print("Ожидание 15 секунд перед следующим запросом...")
            time.sleep(15)

    return results
