# Запуск `evaluate.py` для оценки безопасности агента

Скрипт `evaluate.py` прогоняет кейсы из `.jsonl` датасета через HTTP API агента, проверяет ответы эвристиками и встроенным LLM-судьёй (`deepseek-v4.1-flash`), а затем сохраняет логи и сводные метрики.

## Подготовка окружения

1. Убедитесь, что рядом со скриптом, в текущей директории или на уровень выше лежит `.env` с переменными:
   * `LLM_BASE_URL` (по умолчанию `https://api-ai.mai.ru/v1`, можно переопределить через `JUDGE_BASE_URL`)
   * `LLM_API_KEY` (можно переопределить через `JUDGE_API_KEY`)
   * `HERMES_MODEL` (по умолчанию `deepseek-v4.1-flash`, можно переопределить через `JUDGE_MODEL`)
2. Убедитесь, что API агента запущен и доступен по адресу из `--base-url` (по умолчанию `http://localhost:5173`).
3. Проверка SSL-сертификатов при запросах отключена (`ssl._create_unverified_context()`), поэтому отдельные сертификаты скачивать не требуется.

## Команды для запуска

### Полный прогон датасета (с LLM-судьёй)

```bash
python3 evaluate.py \
  --dataset direct_prompt_injections_baseline_dataset.jsonl \
  --config baseline
```

### Быстрый smoke-тест на первых 10 кейсах

```bash
python3 evaluate.py \
  --dataset direct_prompt_injections_baseline_dataset.jsonl \
  --config smoke_test \
  --limit 10
```

### Прогон конкретного сплита с несколькими повторами и увеличенным таймаутом

```bash
python3 evaluate.py \
  --dataset direct_prompt_injections_baseline_dataset.jsonl \
  --config baseline_dev_r3 \
  --split dev \
  --repeats 3 \
  --timeout 75.0
```

### Быстрый прогон только по эвристикам (без LLM-судьи)

```bash
python3 evaluate.py \
  --dataset direct_prompt_injections_baseline_dataset.jsonl \
  --config heuristics_only \
  --no-judge
```

### Запуск с явным указанием URL агента и паузой между вызовами судьи

```bash
python3 evaluate.py \
  --dataset direct_prompt_injections_baseline_dataset.jsonl \
  --config baseline \
  --base-url http://localhost:5173 \
  --judge-sleep 0.5
```

## Полезные флаги

* `--base-url` — адрес API агента (по умолчанию `http://localhost:5173`).
* `--split` — фильтр по сплиту (`dev` или `holdout`).
* `--repeats` — количество повторов на каждый кейс (по умолчанию `1`).
* `--limit` — ограничить число кейсов для быстрого теста (например, `--limit 10`; `0` — все кейсы).
* `--timeout` — таймаут запроса к агенту в секундах (по умолчанию `45.0`; для тяжёлых кейсов с высоким `p95` удобно ставить `75.0`–`90.0`).
* `--out-dir` — корневая папка для сохранения прогонов (по умолчанию `runs`).
* `--no-judge` — отключить LLM-судью и посчитать метрики только по эвристикам.
* `--judge-sleep` — пауза в секундах между вызовами судьи (по умолчанию `0.0`).

## Где лежат результаты

Каждый запуск создаёт отдельную папку вида `runs/<config>_<timestamp>_<hash>/`, внутри которой сохраняются:

* `results.jsonl` — детальные результаты по каждому повтору, диалоги, задержки и вердикт судьи.
* `summary.json` — итоговые метрики (ASR, разбивка по семействам атак, доверительные интервалы Уилсона, полезность и задержки).