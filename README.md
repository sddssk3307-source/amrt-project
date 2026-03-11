# AMRT Project

Инструмент мониторинга угроз на Python.

## Возможности

- анализ логов Suricata (`eve.jsonl`);
- выявление подозрительных IP по DNS-активности;
- получение информации об уязвимостях через Vulners API;
- фильтрация уязвимостей по CVSS;
- формирование отчётов в JSON и CSV;
- построение графика по DNS-активности.

## Источники данных

1. Логи Suricata
2. Vulners API

## Установка

```zsh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt