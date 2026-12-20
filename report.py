
import json
from pathlib import Path
from datetime import datetime
from collections import Counter

import matplotlib.pyplot as plt


# Каталог для сохранения отчетов
REPORT_DIR = Path("reports")


def get_severity_distribution(events):
    """
    Подсчитывает количество событий для каждого уровня критичности.

    Args:
        events (list[dict]): Результаты итогового анализа.

    Returns:
        dict: Количество событий по уровням критичности.
    """

    distribution = Counter()

    for event in events:
        level = event.get("final_threat_level", "UNKNOWN")

        if level is None:
            level = "UNKNOWN"

        level = str(level).upper()
        distribution[level] += 1

    # Фиксированный порядок отображения уровней
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]

    result = {
        level: distribution.pop(level, 0)
        for level in severity_order
    }

    # Добавляем дополнительные уровни, если они присутствуют
    result.update(distribution)

    return result


def save_report_json(events, output_dir=REPORT_DIR):
    """
    Сохраняет результаты анализа в JSON-файл.

    Args:
        events (list[dict]): Результаты итогового анализа.
        output_dir (Path): Каталог для сохранения отчета.

    Returns:
        Path: Путь к сохраненному JSON-файлу.
    """

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    severity_distribution = get_severity_distribution(events)

    report = {
        "scan_date": datetime.now().astimezone().isoformat(),
        "summary": {
            "total_events": len(events),
            "severity_distribution": severity_distribution
        },
        "events": events
    }

    report_path = output_dir / "report.json"

    with open(report_path, "w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            ensure_ascii=False,
            indent=4,
            default=str
        )

    print(f"[INFO] JSON report saved: {report_path}")

    return report_path


def save_severity_histogram(events, output_dir=REPORT_DIR):
    """
    Строит гистограмму распределения событий по уровням критичности
    и сохраняет ее в формате PNG.

    Args:
        events (list[dict]): Результаты итогового анализа.
        output_dir (Path): Каталог для сохранения графика.

    Returns:
        Path: Путь к сохраненному PNG-файлу.
    """

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    severity_distribution = get_severity_distribution(events)

    # Убираем уровни, для которых нет событий
    levels = [
        level for level, count in severity_distribution.items()
        if count > 0
    ]

    counts = [
        severity_distribution[level]
        for level in levels
    ]

    if not levels:
        print("[WARNING] No events available for histogram.")
        return None

    plt.figure(figsize=(9, 5))

    bars = plt.bar(levels, counts)

    plt.title("Distribution of Events by Severity Level")
    plt.xlabel("Severity Level")
    plt.ylabel("Number of Events")

    plt.grid(axis="y", linestyle="--", alpha=0.5)

    # Подписываем столбцы количеством событий
    for bar, count in zip(bars, counts):
        plt.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            str(count),
            ha="center",
            va="bottom"
        )

    plt.tight_layout()

    histogram_path = output_dir / "severity_histogram.png"

    plt.savefig(
        histogram_path,
        dpi=300,
        bbox_inches="tight"
    )

    plt.close()

    print(f"[INFO] Severity histogram saved: {histogram_path}")

    return histogram_path


def generate_reports(events, output_dir=REPORT_DIR):
    """
    Формирует полный отчет по результатам анализа.

    Args:
        events (list[dict]): Результаты итогового анализа.
        output_dir (Path): Каталог для сохранения отчетов.
    """

    save_report_json(events, output_dir)
    save_severity_histogram(events, output_dir)
