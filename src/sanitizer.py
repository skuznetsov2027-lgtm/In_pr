import re
from dataclasses import dataclass


class InputValidationError(ValueError):
    """Виняток для некоректних вхідних даних до виклику LLM."""
    pass


@dataclass
class SanitizationResult:
    cleaned_text: str
    was_truncated: bool
    redacted_counts: dict[str, int]


class LogSanitizer:
    MIN_LENGTH = 30
    MAX_LENGTH = 8000
    HEAD_KEEP = 2000
    TAIL_KEEP = 6000

    # Порядок важливий: спочатку довгі специфічні токени, потім коротші патерни
    PATTERNS: list[tuple[str, str, re.Pattern]] = [
        (
            "JWT",
            "[REDACTED_JWT]",
            re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        ),
        (
            "BEARER_TOKEN",
            "Bearer [REDACTED_TOKEN]",
            re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
        ),
        (
            "API_KEY_OR_SECRET",
            r"\1=[REDACTED_SECRET]",
            re.compile(
                r"(?i)\b(api[_-]?key|secret|password|passwd|pwd|token|access[_-]?key|private[_-]?key)"
                r"\s*[:=]\s*['\"]?([A-Za-z0-9\-._~+/]{8,})['\"]?"
            ),
        ),
        (
            "EMAIL",
            "[REDACTED_EMAIL]",
            re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        ),
        (
            "IPV4",
            "[REDACTED_IP]",
            re.compile(
                r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
            ),
        ),
        (
            "PHONE_UA",
            "[REDACTED_PHONE]",
            re.compile(r"(?:\+?38)?\s?\(?0\d{2}\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}\b"),
        ),
        (
            "CARD_PAN",
            "[REDACTED_CARD]",
            re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
        ),
    ]

    def process(self, raw_text: str) -> SanitizationResult:
        if not raw_text or not isinstance(raw_text, str):
            raise InputValidationError("Вхідний текст порожній.")

        text = raw_text.strip()
        if len(text) < self.MIN_LENGTH:
            raise InputValidationError(
                f"Додайте текст помилки або опис симптому (мінімум {self.MIN_LENGTH} символів)."
            )

        was_truncated = False
        if len(text) > self.MAX_LENGTH:
            head = text[: self.HEAD_KEEP]
            tail = text[-self.TAIL_KEEP :]
            text = f"{head}\n\n... [TRUNCATED BY SYSTEM: LOG TOO LONG] ...\n\n{tail}"
            was_truncated = True

        redacted_counts: dict[str, int] = {}
        for label, replacement, pattern in self.PATTERNS:
            text, count = pattern.subn(replacement, text)
            if count > 0:
                redacted_counts[label] = count

        return SanitizationResult(
            cleaned_text=text,
            was_truncated=was_truncated,
            redacted_counts=redacted_counts,
        )