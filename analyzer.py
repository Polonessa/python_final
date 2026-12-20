
def analyze_suricata_events(events):
    """
    Анализирует события Suricata и определяет уровень их серьёзности.

    Args:
        events (list): Список событий Suricata в формате JSON.

    Returns:
        list: Список проанализированных событий.
    """

    severity_levels = {
        1: "HIGH",
        2: "MEDIUM",
        3: "LOW"
    }

    analyzed_events = []

    for event in events:
        # Создаём копию исходного события
        analyzed_event = event.copy()

        event_type = event.get("event_type", "unknown")

        if event_type == "alert":
            # Извлекаем severity из вложенного объекта alert
            alert = event.get("alert", {})
            severity = alert.get("severity")

            # Определяем уровень серьёзности
            if severity in severity_levels:
                threat_level = severity_levels[severity]
            else:
                threat_level = "UNKNOWN"

            analyzed_event["severity"] = severity
            analyzed_event["threat_level"] = threat_level

        else:
            # События без alert не рассматриваем как угрозы
            analyzed_event["severity"] = None
            analyzed_event["threat_level"] = "LOW"

        analyzed_events.append(analyzed_event)

    return analyzed_events



def analyze_virustotal_results(results):
    """
    Анализирует результаты проверки IP-адресов через VirusTotal.

    Args:
        results (list): Список результатов проверки IP,
                       полученных из data_collector.py.

    Returns:
        list: Список результатов с оценкой репутации
              и уровнем риска.
    """

    analyzed_results = []

    for result in results:
        analyzed_result = result.copy()

        # Если проверка завершилась ошибкой,
        # оценить репутацию IP невозможно.
        if result.get("status") == "error":
            analyzed_result["risk_level"] = None
            analyzed_result["reputation"] = "UNKNOWN"

            analyzed_results.append(analyzed_result)
            continue

        # Получаем статистику VirusTotal.
        malicious = result.get("malicious", 0)
        suspicious = result.get("suspicious", 0)

        # Определяем уровень риска.
        if malicious >= 5:
            risk_level = "HIGH"
            reputation = "MALICIOUS"

        elif malicious >= 1 or suspicious >= 1:
            risk_level = "MEDIUM"
            reputation = "SUSPICIOUS"

        else:
            risk_level = "LOW"
            reputation = "NO_DETECTIONS"

        # Добавляем результаты анализа.
        analyzed_result["risk_level"] = risk_level
        analyzed_result["reputation"] = reputation

        analyzed_results.append(analyzed_result)

    return analyzed_results


def correlate_threats(suricata_events, virustotal_results):
    """
    Объединяет результаты анализа Suricata и VirusTotal.

    Использует таблицу корреляции для определения итогового
    уровня угрозы.

    Если VirusTotal не предоставил результат проверки IP,
    используется только оценка Suricata.

    Args:
        suricata_events (list): Проанализированные события Suricata.
        virustotal_results (list): Проанализированные результаты VirusTotal.

    Returns:
        list: Список событий с итоговой оценкой угрозы.
    """

    correlation_table = {
        "HIGH": {
            "HIGH": "HIGH",
            "MEDIUM": "HIGH",
            "LOW": "HIGH"
        },
        "MEDIUM": {
            "HIGH": "HIGH",
            "MEDIUM": "MEDIUM",
            "LOW": "MEDIUM"
        },
        "LOW": {
            "HIGH": "HIGH",
            "MEDIUM": "MEDIUM",
            "LOW": "LOW"
        }
    }

    # Создаём словарь результатов VirusTotal по IP-адресам
    virustotal_by_ip = {}

    for result in virustotal_results:
        ip = result.get("ip")

        if ip:
            virustotal_by_ip[ip] = result

    correlated_events = []

    for event in suricata_events:
        correlated_event = event.copy()

        # Получаем IP-адрес из события Suricata
        ip = event.get("dest_ip")

        # Если dest_ip отсутствует, пробуем использовать src_ip
        if not ip:
            ip = event.get("src_ip")

        suricata_level = event.get("threat_level", "LOW")

        # Ищем результат VirusTotal для соответствующего IP
        vt_result = virustotal_by_ip.get(ip)

        if vt_result is None or vt_result.get("risk_level") is None:
            # VirusTotal не смог проверить IP
            final_level = suricata_level
            vt_level = "UNKNOWN"

        else:
            vt_level = vt_result.get("risk_level")

            # Уровень NONE означает отсутствие обнаружений.
            # Для таблицы корреляции используем LOW.
            if vt_level == "NONE":
                vt_level = "LOW"

            if vt_level not in correlation_table:
                final_level = suricata_level
            elif suricata_level not in correlation_table[vt_level]:
                final_level = suricata_level
            else:
                final_level = correlation_table[vt_level][suricata_level]

        correlated_event["virustotal_level"] = vt_level
        correlated_event["final_threat_level"] = final_level

        correlated_events.append(correlated_event)

    return correlated_events
