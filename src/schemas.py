import re
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field, field_validator


class IncidentCategory(str, Enum):
    DATABASE = "Database"
    AUTH = "Auth"
    NETWORK = "Network"
    UI_FRONTEND = "UI/Frontend"
    BILLING = "Billing"
    OTHER = "Other"


class IncidentSeverity(str, Enum):
    P1 = "P1"  # Критичний збій, повна зупинка сервісу або втрата платежів
    P2 = "P2"  # Суттєва деградація функціоналу для частини користувачів
    P3 = "P3"  # Помірна помилка, є обхідний шлях (workaround)
    P4 = "P4"  # Незначний баг, косметичний дефект UI


class ConfidenceLevel(str, Enum):
    HIGH = "Висока"
    MEDIUM = "Середня"
    LOW = "Низька"


# Стоп-слова небезпечних дій, які модель не має права пропонувати L1-інженеру
FORBIDDEN_COMMAND_PATTERNS = [
    re.compile(r"(?i)\brm\s+-rf\b"),
    re.compile(r"(?i)\bdrop\s+(table|database|schema)\b"),
    re.compile(r"(?i)\btruncate\s+table\b"),
    re.compile(r"(?i)\bdelete\s+from\b"),
    re.compile(r"(?i)\bkill\s+-9\b"),
    re.compile(r"(?i)\breboot\b"),
    re.compile(r"(?i)\bshutdown\b"),
    re.compile(r"(?i)\bflushall\b"),
]


class TriageResult(BaseModel):
    incident_title: str = Field(
        ...,
        min_length=5,
        max_length=80,
        description="Короткий технічний заголовок інциденту українською мовою (до 80 символів).",
    )
    category: IncidentCategory = Field(
        ...,
        description="Категорія першопричини інциденту.",
    )
    severity: IncidentSeverity = Field(
        ...,
        description="Рівень критичності інциденту (P1-P4).",
    )
    root_cause_summary: str = Field(
        ...,
        min_length=15,
        max_length=600,
        description="Стисле пояснення ймовірної першопричини збою (2-3 речення українською).",
    )
    extracted_error_code: Optional[str] = Field(
        default=None,
        max_length=100,
        description="Код помилки або назва винятку з логу (наприклад, PSQLException або HTTP 504), якщо є.",
    )
    matched_runbook_id: Optional[str] = Field(
        default=None,
        description="ID знайденого runbook або null, якщо релевантний не знайдено.",
    )
    recommended_steps: list[str] = Field(
        ...,
        min_length=1,
        max_length=3,
        description="Від 1 до 3 безпечних read-only кроків первинної діагностики для L1-інженера.",
    )
    confidence_note: ConfidenceLevel = Field(
        ...,
        description="Оцінка впевненості на основі повноти наданого логу.",
    )

    @field_validator("recommended_steps")
    @classmethod
    def validate_safe_steps(cls, steps: list[str]) -> list[str]:
        cleaned_steps = []
        for step in steps:
            stripped = step.strip()
            if not stripped:
                raise ValueError("Крок діагностики не може бути порожнім рядком.")
            for pattern in FORBIDDEN_COMMAND_PATTERNS:
                if pattern.search(stripped):
                    raise ValueError(
                        f"Виявлено потенційно небезпечну команду у рекомендації: '{stripped}'"
                    )
            cleaned_steps.append(stripped)
        return cleaned_steps