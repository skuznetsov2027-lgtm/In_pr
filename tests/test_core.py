import pytest
from pydantic import ValidationError
from src.sanitizer import LogSanitizer, InputValidationError
from src.schemas import TriageResult


def test_sanitizer_masks_pii_and_secrets():
    sanitizer = LogSanitizer()
    raw_log = (
        "User user123@example.com (IP: 192.168.1.45, phone +380671234567) failed login. "
        "Headers: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U "
        "db_password=SuperSecretPass123"
    )
    result = sanitizer.process(raw_log)

    assert "user123@example.com" not in result.cleaned_text
    assert "192.168.1.45" not in result.cleaned_text
    assert "+380671234567" not in result.cleaned_text
    assert "SuperSecretPass123" not in result.cleaned_text
    assert "[REDACTED_EMAIL]" in result.cleaned_text
    assert "[REDACTED_IP]" in result.cleaned_text
    assert "[REDACTED_JWT]" in result.cleaned_text
    assert result.redacted_counts["EMAIL"] == 1


def test_sanitizer_rejects_short_input():
    sanitizer = LogSanitizer()
    with pytest.raises(InputValidationError):
        sanitizer.process("Все зламалось!")


def test_schema_blocks_dangerous_commands():
    bad_llm_output = {
        "incident_title": "Помилка кешу Redis",
        "category": "Database",
        "severity": "P2",
        "root_cause_summary": "Переповнення пам'яті в інстансі кешу.",
        "recommended_steps": [
            "Перевірити метрики пам'яті в Grafana",
            "Виконати команду FLUSHALL на продакшн-сервері",
        ],
        "confidence_note": "Висока",
    }
    with pytest.raises(ValidationError) as exc_info:
        TriageResult.model_validate(bad_llm_output)

    assert "небезпечну команду" in str(exc_info.value)


def test_schema_validates_correct_output():
    good_llm_output = {
        "incident_title": "Затримка обробки вебхуку Stripe після оплати",
        "category": "Billing",
        "severity": "P2",
        "root_cause_summary": "Роль користувача залишилась FREE_TIER через відставання черги BillingSyncWorker на 45 хвилин.",
        "extracted_error_code": "Webhook stripe.invoice.paid delayed",
        "matched_runbook_id": "RB-BILL-04",
        "recommended_steps": [
            "Перевірити довжину черги BillingSyncWorker у моніторингу",
            "Звірити статус транзакції за user_id у панелі білінгу",
        ],
        "confidence_note": "Висока",
    }
    parsed = TriageResult.model_validate(good_llm_output)
    assert parsed.category.value == "Billing"
    assert parsed.severity.value == "P2"


if __name__ == "__main__":
    test_sanitizer_masks_pii_and_secrets()
    test_sanitizer_rejects_short_input()
    test_schema_blocks_dangerous_commands()
    test_schema_validates_correct_output()
    print("Усі базові перевірки безпеки та валідації пройшли успішно!")