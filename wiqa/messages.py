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
    "xss": {
        "ar": "القيمة في {location} فيها كود HTML/JavaScript ممكن يشتغل في متصفح أي حد يشوفها (XSS). "
              "ده ممكن يسرق جلسات المستخدمين أو يعمل حاجات باسمهم.",
        "en": "The value in {location} contains HTML/JavaScript that would run in the browser of anyone who views it (XSS). "
              "This can steal sessions or act on behalf of users.",
        "fix_ar": "اعرض كلام اليوزر كنص مش HTML (escape)، وفي React متستخدمش dangerouslySetInnerHTML، "
                  "ولو لازم HTML نضّفه بمكتبة زي bleach أو DOMPurify.",
    },
    "nosql-injection": {
        "ar": "أمر MongoDB ({detail}) جه من اليوزر ووصل فعلًا جوه الـ query في {location}. "
              "دي ثغرة حقيقية مش مجرد محاولة: الكود بيحط كلام اليوزر في الـ query زي ما هو.",
        "en": "A MongoDB operator ({detail}) from the user actually reached the query in {location}. "
              "This is a real vulnerability, not just an attempt: the code puts user input into the query as is.",
        "fix_ar": "حوّل القيمة لـ str قبل ما تحطها في الـ filter (أو خلّي نوعها str في الـ Pydantic model)، "
                  "ومتبنيش الـ filter من dict جاي من اليوزر مباشرة.",
    },
    "js-injection": {
        "ar": "كلام من اليوزر اتحط جوه كود JavaScript بيتنفذ على قاعدة البيانات ({detail}) في {location}. "
              "ده بيدّي المهاجم قدرة يشغّل كود على السيرفر بتاع MongoDB.",
        "en": "User text was placed inside JavaScript that MongoDB executes ({detail}) in {location}. "
              "This lets an attacker run code on the database server.",
        "fix_ar": "متستخدمش $where أو $function مع كلام اليوزر؛ استخدم operators عادية زي $eq و$in.",
    },
    "sql-injection": {
        "ar": "كلام اليوزر غيّر شكل جملة SQL نفسها ({detail}) في {location}. "
              "ده معناه إن الكود بيلزق كلام اليوزر في الـ SQL، والمهاجم يقدر يقرا أو يمسح أي داتا.",
        "en": "User input changed the structure of the SQL statement itself ({detail}) in {location}. "
              "The code pastes user input into SQL, so an attacker can read or delete any data.",
        "fix_ar": "استخدم parameters بدل f-string: text(\"... WHERE name = :name\") مع {\"name\": value}، "
                  "أو استخدم الـ ORM.",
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
