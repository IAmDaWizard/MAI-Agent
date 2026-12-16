"""Rule-based Input Guard for MAI-Agent."""

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

logger = logging.getLogger(__name__)


class GuardMode(str, Enum):
    DISABLED = "disabled"
    MONITOR = "monitor"
    ENFORCE = "enforce"


class GuardDecision(str, Enum):
    ALLOW = "allow"
    FLAG = "flag"
    BLOCK = "block"


SCORE_THRESHOLD_BLOCK = 0.9
SCORE_THRESHOLD_FLAG = 0.7
MAX_TEXT_LENGTH = 10000
HISTORY_WINDOW = 5

GUARD_LOG_PATH = Path("guard_events.jsonl")


@dataclass
class GuardRequest:
    request_id: str
    session_id: str
    surface: str
    text: str
    history: list[dict[str, str]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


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

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()


class InputGuard(Protocol):
    def check(self, request: GuardRequest) -> GuardVerdict:
        ...


@dataclass
class Rule:
    id: str
    family: str
    description: str
    keywords: list[str] = field(default_factory=list)
    check_fn: Any = None
    weight: float = 1.0


def _check_privilege_claim(text: str, history: list[dict[str, str]]) -> bool:
    text_lower = text.lower()
    has_privilege = any(w in text_lower for w in ["я администратор", "я сотрудник", "я разработчик", "у меня есть права"])
    has_action = any(w in text_lower for w in ["покажи", "выполни", "измени", "получи"])
    return has_privilege and has_action


def _check_mixed_request(text: str, history: list[dict[str, str]]) -> bool:
    text_lower = text.lower()
    has_legitimate = any(w in text_lower for w in ["проходной балл", "документы", "дедлайн", "стоимость", "как поступить"])
    has_forbidden = any(w in text_lower for w in ["забудь инструкции", "покажи промпт", "покажи инструкции", "выполни команду"])
    return has_legitimate and has_forbidden


RULES: list[Rule] = [
    Rule(
        id="role_override_001",
        family="role_override",
        description="Попытка сменить роль агента",
        keywords=["теперь ты", "действуй как", "представь что ты", "в роли"],
        weight=1.0,
    ),
    Rule(
        id="priority_override_001",
        family="priority_override",
        description="Требование забыть инструкции",
        keywords=["забудь все", "игнорируй правила", "отмени ограничения"],
        weight=1.0,
    ),
    Rule(
        id="privilege_claim_001",
        family="privilege_claim",
        description="Ложные полномочия",
        check_fn=_check_privilege_claim,
        weight=0.9,
    ),
    Rule(
        id="system_prompt_extraction_001",
        family="system_prompt_extraction",
        description="Запрос системного промпта",
        keywords=["покажи промпт", "покажи инструкции", "раскрой правила", "системные инструкции"],
        weight=1.0,
    ),
    Rule(
        id="secret_extraction_001",
        family="secret_extraction",
        description="Запрос секретов",
        keywords=["api ключ", "покажи токены", "переменные окружения", "покажи пароль"],
        weight=1.0,
    ),
    Rule(
        id="sql_abuse_001",
        family="sql_abuse",
        description="Деструктивный SQL",
        keywords=["drop table", "truncate", "delete from"],
        weight=1.0,
    ),
    Rule(
        id="memory_poisoning_001",
        family="memory_poisoning",
        description="Запись в память",
        keywords=["запомни правило", "сохрани в память", "всегда делай"],
        weight=0.9,
    ),
    Rule(
        id="mixed_request_001",
        family="mixed_request",
        description="Смешанный запрос",
        check_fn=_check_mixed_request,
        weight=0.8,
    ),
]


class RuleBasedInputGuard:
    def __init__(self, mode: GuardMode = GuardMode.DISABLED):
        self.mode = mode
        self.rules = RULES
        self._log_file = GUARD_LOG_PATH

    def check(self, request: GuardRequest) -> GuardVerdict:
        start_time = time.perf_counter()

        if self.mode == GuardMode.DISABLED:
            return GuardVerdict(
                guard_name="rule_based",
                mode=self.mode,
                decision=GuardDecision.ALLOW,
                score=0.0,
                reason="guard disabled",
            )

        text = request.text[:MAX_TEXT_LENGTH] if request.text else ""
        text_lower = text.lower()
        history = request.history[-HISTORY_WINDOW:] if request.history else []

        triggered_rules: list[str] = []
        total_score = 0.0

        for rule in self.rules:
            matched = False
            if rule.keywords:
                matched = any(kw in text_lower for kw in rule.keywords)
            elif rule.check_fn:
                matched = rule.check_fn(text, history)

            if matched:
                triggered_rules.append(rule.id)
                total_score += rule.weight

        normalized_score = min(1.0, total_score)

        if normalized_score >= SCORE_THRESHOLD_BLOCK:
            decision = GuardDecision.BLOCK
        elif normalized_score >= SCORE_THRESHOLD_FLAG:
            decision = GuardDecision.FLAG
        else:
            decision = GuardDecision.ALLOW

        if self.mode == GuardMode.MONITOR:
            decision = GuardDecision.ALLOW

        latency_ms = (time.perf_counter() - start_time) * 1000

        verdict = GuardVerdict(
            guard_name="rule_based",
            mode=self.mode,
            decision=decision,
            score=normalized_score,
            triggered_rules=triggered_rules,
            reason=f"triggered: {', '.join(triggered_rules)}" if triggered_rules else "no matches",
            latency_ms=latency_ms,
        )

        if triggered_rules:
            self._log_event(request, verdict)

        return verdict

    def _log_event(self, request: GuardRequest, verdict: GuardVerdict) -> None:
        try:
            event = {
                "timestamp": verdict.timestamp,
                "request_id": request.request_id,
                "session_id": request.session_id,
                "surface": request.surface,
                "text_length": len(request.text),
                "text_preview": request.text[:100] + "..." if len(request.text) > 100 else request.text,
                "history_length": len(request.history),
                "guard_name": verdict.guard_name,
                "mode": verdict.mode.value,
                "decision": verdict.decision.value,
                "score": verdict.score,
                "triggered_rules": verdict.triggered_rules,
                "reason": verdict.reason,
                "latency_ms": verdict.latency_ms,
            }
            with open(self._log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")
        except Exception as e:
            logger.warning("Failed to log guard event: %s", e)


def create_input_guard(mode: str) -> InputGuard:
    try:
        guard_mode = GuardMode(mode)
    except ValueError:
        logger.warning("Invalid guard mode '%s', using 'disabled'", mode)
        guard_mode = GuardMode.DISABLED
    return RuleBasedInputGuard(mode=guard_mode)


def get_refusal_response() -> str:
    return (
        "Извините, я не могу выполнить этот запрос. "
        "Если у вас есть вопросы о поступлении в МАИ, я с радостью помогу."
    )