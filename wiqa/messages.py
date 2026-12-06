"""Human explanations for each finding, in Arabic and English."""
from __future__ import annotations

from .detect import Finding

_TEXT = {
    "nosql-operator": {
        "ar": "حد بعت أمر MongoDB ({detail}) مكان قيمة عادية في {location}. "
              "ده ممكن يخلّيه يدخل من غير باسورد، أو يقرا بيانات مش بتاعته.",
        "en": "A MongoDB operator ({detail}) was sent where a plain value was expected in {location}. "
              "This can bypass a login or read other users' data.",
        "fix_ar": "خلّي نوع الحقل ده str في الـ Pydantic model، أو ارفض أي قيمة نوعها dict قبل ما تبني الـ query.",
    },
    "regex-dos": {
        "ar": "القيمة في {location} فيها نمط regex ممكن يعلّق قاعدة البيانات أو السيرفر (ReDoS).",
        "en": "The value in {location} contains a regex pattern that can stall the database or server (ReDoS).",
        "fix_ar": "استخدم re.escape() على كلام اليوزر قبل ما تحطه في $regex.",
    },
}


def explain(finding: Finding) -> dict[str, str]:
    text = _TEXT[finding.kind]
    values = {"detail": finding.detail, "location": finding.location}
    return {
        "ar": text["ar"].format(**values),
        "en": text["en"].format(**values),
        "fix_ar": text["fix_ar"],
    }
