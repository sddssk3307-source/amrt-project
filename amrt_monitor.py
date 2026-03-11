import os
import json
import requests
import pandas as pd
import matplotlib.pyplot as plt


def load_config(config_path="config.json"):
    with open(config_path, "r", encoding="utf-8") as file:
        return json.load(file)


def ensure_directories(report_dir):
    os.makedirs(report_dir, exist_ok=True)


def load_suricata_logs(log_file):
    records = []

    if not os.path.exists(log_file):
        print(f"[!] Файл логов не найден: {log_file}")
        return records

    with open(log_file, "r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            line = line.strip()
            if not line:
                continue

            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as error:
                print(f"[!] Ошибка JSON в строке {line_number}: {error}")

    return records


def analyze_dns_activity(records, dns_threshold):
    dns_events = []

    for record in records:
        if record.get("event_type") == "dns":
            dns_events.append({
                "timestamp": record.get("timestamp"),
                "src_ip": record.get("src_ip"),
                "dest_ip": record.get("dest_ip"),
                "query": record.get("dns", {}).get("rrname")
            })

    if not dns_events:
        return pd.DataFrame(), pd.DataFrame()

    df_dns = pd.DataFrame(dns_events)
    ip_counts = df_dns.groupby("src_ip").size().reset_index(name="dns_requests")

    suspicious_ips = ip_counts[ip_counts["dns_requests"] > dns_threshold]
    suspicious_ips = suspicious_ips.sort_values(by="dns_requests", ascending=False)

    return df_dns, suspicious_ips


def extract_alerts(records):
    alerts = []

    for record in records:
        if record.get("event_type") == "alert":
            alerts.append({
                "timestamp": record.get("timestamp"),
                "src_ip": record.get("src_ip"),
                "dest_ip": record.get("dest_ip"),
                "severity": record.get("alert", {}).get("severity"),
                "signature": record.get("alert", {}).get("signature")
            })

    return pd.DataFrame(alerts)


def fetch_vulnerabilities_from_api(api_url, query, size, api_key):
    if not api_key:
        print("[!] Переменная окружения VULNERS_API_KEY не задана.")
        return None

    headers = {
        "Content-Type": "application/json",
        "X-Api-Key": api_key
    }

    payload = {
        "query": query,
        "skip": 0,
        "size": size,
        "fields": ["id", "title", "cvss", "published"]
    }

    try:
        response = requests.post(api_url, headers=headers, json=payload, timeout=20)
        response.raise_for_status()
        return response.json()
    except requests.RequestException as error:
        print(f"[!] Ошибка запроса к Vulners API: {error}")
        return None


def parse_vulnerabilities_from_api(vulners_data):
    vulnerabilities = []

    try:
        documents = vulners_data.get("data", {}).get("search", [])

        for item in documents:
            cvss_data = item.get("cvss", {})
            score = cvss_data.get("score", 0)

            vulnerabilities.append({
                "id": item.get("id"),
                "title": item.get("title"),
                "cvss": score,
                "published": item.get("published"),
                "source": "Vulners API"
            })
    except Exception as error:
        print(f"[!] Ошибка обработки данных Vulners: {error}")

    return pd.DataFrame(vulnerabilities)


def filter_high_cvss(df_vulns, cvss_threshold):
    if df_vulns.empty:
        return df_vulns

    return df_vulns[df_vulns["cvss"] >= cvss_threshold].sort_values(
        by="cvss",
        ascending=False
    )


def simulate_response(suspicious_ips, high_cvss_vulns, alerts_df):
    print("\n=== Реагирование на угрозы ===")

    if not suspicious_ips.empty:
        for _, row in suspicious_ips.iterrows():
            print(
                f"[ALERT] Подозрительный IP: {row['src_ip']} | "
                f"DNS-запросов: {row['dns_requests']} | "
                f"Действие: имитация блокировки"
            )

    if not high_cvss_vulns.empty:
        for _, row in high_cvss_vulns.iterrows():
            print(
                f"[VULNERABILITY] {row['id']} | "
                f"CVSS: {row['cvss']} | "
                f"Источник: {row['source']} | "
                f"Название: {row['title']}"
            )

    if not alerts_df.empty:
        for _, row in alerts_df.iterrows():
            print(
                f"[SURICATA ALERT] {row['timestamp']} | "
                f"{row['src_ip']} -> {row['dest_ip']} | "
                f"Severity: {row['severity']} | "
                f"Signature: {row['signature']}"
            )

    if suspicious_ips.empty and high_cvss_vulns.empty and alerts_df.empty:
        print("[OK] Угроз не обнаружено.")


def save_reports(report_dir, suspicious_ips, high_cvss_vulns, alerts_df):
    suspicious_ips_csv = os.path.join(report_dir, "suspicious_ips.csv")
    high_cvss_csv = os.path.join(report_dir, "high_cvss_vulns.csv")
    report_json = os.path.join(report_dir, "report.json")

    if not suspicious_ips.empty:
        suspicious_ips.to_csv(suspicious_ips_csv, index=False)

    if not high_cvss_vulns.empty:
        high_cvss_vulns.to_csv(high_cvss_csv, index=False)

    report_data = {
        "suspicious_ips": suspicious_ips.to_dict(orient="records") if not suspicious_ips.empty else [],
        "high_cvss_vulnerabilities": high_cvss_vulns.to_dict(orient="records") if not high_cvss_vulns.empty else [],
        "suricata_alerts": alerts_df.to_dict(orient="records") if not alerts_df.empty else []
    }

    with open(report_json, "w", encoding="utf-8") as file:
        json.dump(report_data, file, indent=4, ensure_ascii=False)

    print(f"[+] JSON-отчёт сохранён: {report_json}")

    if not suspicious_ips.empty:
        print(f"[+] CSV с подозрительными IP сохранён: {suspicious_ips_csv}")

    if not high_cvss_vulns.empty:
        print(f"[+] CSV с опасными уязвимостями сохранён: {high_cvss_csv}")


def build_chart(report_dir, df_dns):
    if df_dns.empty:
        print("[i] Нет DNS-данных для построения графика.")
        return

    ip_counts = df_dns.groupby("src_ip").size().reset_index(name="dns_requests")
    top_ips = ip_counts.sort_values(by="dns_requests", ascending=False).head(5)

    chart_file = os.path.join(report_dir, "top_ip_dns_requests.png")

    plt.figure(figsize=(8, 5))
    plt.bar(top_ips["src_ip"], top_ips["dns_requests"], color="steelblue")
    plt.title("Топ-5 IP по количеству DNS-запросов")
    plt.xlabel("IP-адрес")
    plt.ylabel("Количество DNS-запросов")
    plt.tight_layout()
    plt.savefig(chart_file)
    plt.close()

    print(f"[+] График сохранён: {chart_file}")


def main():
    print("=== Запуск системы мониторинга угроз ===")

    config = load_config()

    log_file = config["log_file"]
    report_dir = config["report_dir"]
    dns_threshold = config["dns_threshold"]
    cvss_threshold = config["cvss_threshold"]
    vulners_api_url = config["vulners_api_url"]
    vulners_query = config["vulners_query"]
    vulners_size = config["vulners_size"]

    vulners_api_key = os.getenv("VULNERS_API_KEY", "")

    ensure_directories(report_dir)

    records = load_suricata_logs(log_file)
    print(f"[+] Загружено записей: {len(records)}")

    df_dns, suspicious_ips = analyze_dns_activity(records, dns_threshold)
    alerts_df = extract_alerts(records)

    vulners_data = fetch_vulnerabilities_from_api(
        vulners_api_url,
        vulners_query,
        vulners_size,
        vulners_api_key
    )

    if vulners_data is None:
        df_vulns = pd.DataFrame()
    else:
        print("[+] Данные об уязвимостях получены из Vulners API.")
        df_vulns = parse_vulnerabilities_from_api(vulners_data)

    high_cvss_vulns = filter_high_cvss(df_vulns, cvss_threshold)

    simulate_response(suspicious_ips, high_cvss_vulns, alerts_df)
    save_reports(report_dir, suspicious_ips, high_cvss_vulns, alerts_df)
    build_chart(report_dir, df_dns)

    print("[+] Работа завершена.")


if __name__ == "__main__":
    main()