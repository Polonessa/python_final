import ssl

import smtplib

from email.message import EmailMessage

from config import (
    SMTP_SERVER,
    SMTP_PORT,
    EMAIL_SENDER,
    EMAIL_PASSWORD,
    EMAIL_RECEIVER
)

def determine_action(threat_level):
    """
    Определяет действие в зависимости от уровня угрозы.

    Args:
        threat_level (str): Уровень угрозы (HIGH, MEDIUM, LOW).

    Returns:
        str: Название действия (BLOCK, ALERT, MONITOR).
    """

    actions = {
        "HIGH": "BLOCK",
        "MEDIUM": "ALERT",
        "LOW": "MONITOR"
    }

    return actions.get(str(threat_level).upper(), "MONITOR")


def send_alert_email(ip, action):
    """
    Отправляет уведомление на электронную почту
    в зависимости от уровня угрозы.

    Args:
        ip (str): IP-адрес обнаруженной угрозы.
        action (str): Действие, определенное для угрозы.

    Returns:
        bool: True, если письмо успешно отправлено,
              False в противном случае.
    """

    if action == "BLOCK":
        subject = "!EMERGENCY! Critical threat detected"
        body = (
            f"!EMERGENCY! Vulnerable IP address {ip} "
            f"detected. Block it immediately!"
        )

    elif action == "ALERT":
        subject = "WARNING! Suspicious IP detected"
        body = f"WARNING! Suspicious IP address {ip} detected."

    else:
        return False

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = EMAIL_SENDER
    message["To"] = EMAIL_RECEIVER
    message.set_content(body)

    context = ssl.create_default_context()

    try:
        server = smtplib.SMTP_SSL(
            SMTP_SERVER,
            SMTP_PORT,
            timeout=30,
            context=context
        )

        with server:
            server.login(EMAIL_SENDER, EMAIL_PASSWORD)

            server.send_message(message)

        return True

    except (smtplib.SMTPException, OSError) as error:
        print(
            f"[ERROR] {type(error).__name__}: {error}"
        )

        return False

def respond_to_threats(threats):
    """
    Выполняет реагирование на обнаруженные угрозы.

    Для каждой угрозы определяет необходимое действие,
    отправляет уведомление при необходимости и сохраняет
    результат реагирования.

    Args:
        threats (list): Список проанализированных угроз.

    Returns:
        list: Список результатов реагирования.
    """

    response_results = []

    print("\n" + "=" * 60)
    print("THREAT RESPONSE")
    print("=" * 60)

    for threat in threats:

        # Получаем IP-адрес и итоговый уровень угрозы
        ip = (
			threat.get("dest_ip")
			or threat.get("src_ip")
			or threat.get("ip")
			or "UNKNOWN"
		)

        threat_level = threat.get(
            "final_threat_level",
            threat.get("threat_level", "UNKNOWN")
		)

        # Определяем необходимое действие
        action = determine_action(threat_level)

        # Формируем результат реагирования
        if action in ("BLOCK", "ALERT"):

            email_sent = send_alert_email(ip, action)

            if email_sent:
                status = "SUCCESS"
                message = "Email notification sent"
            else:
                status = "FAILED"
                message = "Failed to send email notification"

        else:
            status = "MONITORED"
            message = "No response required"

        # Выводим результат в консоль
        print(
            f"[{action}] IP: {ip} | "
            f"Threat level: {threat_level} | "
            f"Status: {status}"
        )

        # Записываем результат реагирования
        response_results.append({
            "ip": ip,
            "threat_level": threat_level,
            "action": action,
            "status": status,
            "message": message
        })

    print("=" * 60)
    print(f"Total threats processed: {len(response_results)}")
    print("=" * 60)

    return response_results
