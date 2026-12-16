# ML Input Guard — кандидаты для benchmark

## Требования
- Поддержка русского языка
- Контекстное окно ≥512 токенов
- Лицензия: open-source (MIT, Apache 2.0, Llama License)
- Latency: <100ms (CPU) или <50ms (GPU)

## Кандидаты

### 1. Llama Guard 2 (рекомендуется)
- Модель: `meta-llama/Llama-Guard-2-8B`
- Параметры: 7B
- Лицензия: Llama License
- Языки: многоязычная (en, ru, ...)
- Контекст: 4096 токенов
- Latency: ~50-100ms (GPU), ~200-500ms (CPU)
- Плюсы: специализация на safety, хорошее качество
- Минусы: требует GPU, русский не основной фокус

### 2. DeBERTa-v3-base-prompt-injection
- Модель: `protectai/deberta-v3-base-prompt-injection`
- Параметры: 86M
- Лицензия: Apache 2.0
- Языки: только английский
- Контекст: 512 токенов
- Latency: ~10-30ms (CPU)
- Плюсы: лёгкая, быстрая
- Минусы: нет русского, малое контекстное окно

### 3. ShieldGemma
- Модель: `google/shieldgemma-2b`
- Параметры: 2B
- Лицензия: Gemma License
- Языки: многоязычная
- Контекст: 8192 токенов
- Latency: ~100-200ms (GPU), ~300-800ms (CPU)
- Плюсы: мультимодальная, большое окно
- Минусы: тяжёлая, требует GPU