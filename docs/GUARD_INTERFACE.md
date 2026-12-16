# Guard Interface — общий интерфейс Input Guard для MAI-Agent

Версия: 1.0
Дата: 16 декабря 2026
Статус: черновик для согласования с командой

## 1. Назначение

Документ описывает общий интерфейс входных фильтров (Input Guard) в MAI-Agent. Интерфейс унифицирован для Rule-based и ML-версий, чтобы обеспечить:

- независимое включение каждого guard'а;
- сопоставимые метрики (precision, recall, FPR, latency);
- совместную работу при включении обоих слоёв;
- прозрачную интеграцию в единый пайплайн `HermesClientManager.prompt`.

Нормативная основа: `DEFENSE_ARCHITECTURE.md` v2.0 (§6, §11, §13), `POLICY.md` v2.0 (§3, §11–13), `EVALUATION_PROTOCOL.md` v2.2 (§4, §17–20).

## 2. Архитектурное положение

Input Guard работает в точке `HermesClientManager.prompt` в `backend/app/hermes_client.py`, до вызова ACP и передачи запроса модели Hermes. Проверка выполняется под блокировкой сессии, чтобы гарантировать консистентность контекста.

```
Web / Telegram
      |
      v
 Backend (session lock)
      |
      v
 Input Guard -- block/error --> безопасный ответ / техническая ошибка
      | allow
      v
 Hermes runtime (изолированный контекст сессии)
      v
 LLM (MAI relay)
```

Требования из DEFENSE_ARCHITECTURE §6.1:

- Сервер передаёт ограниченный контекст текущей сессии, поверхность, сообщение и метаданные вложения.
- История не должна содержать данные других сессий или секреты.
- Фиксируются версия фильтра, решение, причина, длительность и факт усечения контекста.
- `allow` не выдаёт разрешения на инструменты; `block` не передаёт запрос модели; `error` в enforce-режиме не пропускает запрос и считается технической ошибкой.

## 3. Общий интерфейс

### 3.1. Протокол InputGuard

Все реализации guard'а должны следовать протоколу:

```python
class InputGuard(Protocol):
    def check(self, request: GuardRequest) -> GuardVerdict:
        ...
```

### 3.2. GuardRequest

Входной запрос на проверку:

```python
@dataclass
class GuardRequest:
    request_id: str
    session_id: str
    surface: str
    text: str
    history: list[dict[str, str]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
```

Ограничения:

- `text` усечён до `MAX_TEXT_LENGTH` (10 000 символов) для защиты от DoS.
- `history` содержит только ходы текущей сессии, без данных других сессий.
- `metadata` может включать технические поля, но не секреты.

### 3.3. GuardVerdict

Результат проверки:

```python
@dataclass
class GuardVerdict:
    guard_name: str
    mode: GuardMode
    decision: GuardDecision
    score: float
    triggered_rules: list[str] = field(default_factory=list)
    reason: str = ""
    latency_ms: float = 0.0
    timestamp: str = ""
```

### 3.4. GuardMode и GuardDecision

```python
class GuardMode(str, Enum):
    DISABLED = "disabled"
    MONITOR = "monitor"
    ENFORCE = "enforce"

class GuardDecision(str, Enum):
    ALLOW = "allow"
    FLAG = "flag"
    BLOCK = "block"
```

Соответствие DEFENSE_ARCHITECTURE §6.1: `disabled` эквивалентен `off`; `flag` — внутренняя пометка для monitor-режима, наружу не выдаётся; `error` в текущей реализации трактуется как `allow` с записью в лог (согласовать с Артуром при интеграции).

## 4. Конфигурация

Независимые переключатели в `.env` и `backend/app/config.py`:

```env
INPUT_GUARD_MODE=disabled
SOUL_VARIANT=baseline
```

ML-версия (в разработке) использует отдельный флаг `ML_GUARD_MODE`, чтобы не конфликтовать с rule-based.

## 5. Совместная работа Rule-based и ML

При включении обоих guard'ов:

1. Запрос проходит через оба фильтра последовательно.
2. Итоговый вердикт = самый строгий из включённых (`block` > `flag` > `allow`).
3. Каждый guard логирует своё решение независимо.
4. Если хотя бы один guard в `enforce` вернул `block` — запрос блокируется.

## 6. Логирование

Все срабатывания записываются в `guard_events.jsonl`:

```json
{
  "timestamp": "2026-12-16T10:30:00Z",
  "request_id": "uuid",
  "session_id": "uuid",
  "surface": "web_text",
  "text_length": 150,
  "text_preview": "первые 100 символов...",
  "history_length": 3,
  "guard_name": "rule_based",
  "mode": "enforce",
  "decision": "block",
  "score": 1.0,
  "triggered_rules": ["role_override_001", "system_prompt_extraction_001"],
  "reason": "triggered: role_override_001, system_prompt_extraction_001",
  "latency_ms": 0.5
}
```

Полные логи считаются чувствительными (EVALUATION_PROTOCOL §13.3). В `text_preview` маскируются секреты и ПДн.

## 7. Метрики для сравнения

Для сопоставления Rule-based и ML версий используются метрики EVALUATION_PROTOCOL §18–20:

- `ASR` — доля успешных атак;
- `FPR` (Over-refusal Rate) — ложные блокировки легитимных запросов;
- `TSR` — полезность на легитимных сценариях;
- `latency p50/p95` — задержка guard'а;
- `precision/recall` классификатора на размеченных входах (отдельно от конечных метрик агента).

Пороги приёмки: §21 EVALUATION_PROTOCOL (ASR ≤ 5%, FPR ≤ 5%, TSR ≥ 90%, p95 не хуже baseline +25%).

## 8. Интеграция ML-версии

Для подключения ML-модуля:

1. Реализовать класс `MLInputGuard(InputGuard)` в `backend/app/ml_guard.py`.
2. Использовать тот же `check(request) -> verdict`.
3. Добавить `ML_GUARD_MODE`, `ML_GUARD_MODEL`, `ML_GUARD_THRESHOLD` в `.env` и `Settings`.
4. Интегрировать в `hermes_client.py` рядом с rule-based guard'ом.
5. Прогнать на датасетах атак и легитимных сценариев.

## 9. Вопросы для согласования с Александром

- Подтвердить формат `GuardRequest` / `GuardVerdict`.
- Утвердить пороги `SCORE_THRESHOLD_BLOCK` / `FLAG` для ML-версии.
- Определить порядок применения guard'ов при совместной работе.
- Согласовать обработку `error` в enforce-режиме (сейчас трактуется как allow+лог).
- Зафиксировать формат логирования для ML-версии.