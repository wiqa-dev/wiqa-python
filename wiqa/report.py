"""Monthly report in Arabic for a site owner, built from Wiqa's events file.

Turn the events file on in the middleware:
    app.add_middleware(WiqaMiddleware, mode="block", events_file="/var/log/wiqa/events.jsonl")
Then, once a month:
    python -m wiqa.report /var/log/wiqa/events.jsonl --month 2026-12 --site "متجر الريحان" -o report.html
The HTML is one self-contained page: open it, print it to PDF, send it. It holds counts, kinds, paths and
dates only; Wiqa never records what the attacker typed, so the report cannot leak it either.
"""
from __future__ import annotations

import argparse
import html
import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator

KIND_AR = {
    "nosql-operator": "حقن أوامر MongoDB",
    "nosql-injection": "حقن أوامر MongoDB",
    "js-injection": "تشغيل كود جوه قاعدة البيانات",
    "regex-dos": "محاولة تعليق السيرفر",
    "xss": "زرع كود في الصفحات (XSS)",
    "sql-injection": "حقن أوامر SQL",
    "command-injection": "تشغيل أوامر على السيرفر",
    "path-traversal": "فتح ملفات ممنوعة",
    "ssrf": "استغلال السيرفر للوصول للشبكة الداخلية",
    "idor": "فتح بيانات مستخدم تاني",
    "brute-force": "تخمين باسوردات",
    "unsafe-deserialization": "بيانات بتشغّل كود",
    "template-injection": "كود جوه القوالب",
    "xml-external-entity": "XML بيقرا ملفات",
    "malicious-upload": "ملف مرفوع متنكر",
    "cross-site-request": "طلب من موقع تاني باسم المستخدم",
    "error-leak": "صفحة خطأ بتكشف تفاصيل",
    "misconfig": "إعداد خطر",
    "weak-password-hash": "تخزين باسوردات ضعيف",
    "jwt-misuse": "إعداد توكن ضعيف",
    "ban": "حظر مؤقت لعنوان",
}
WEAKNESS_KINDS = {"error-leak", "misconfig", "weak-password-hash", "jwt-misuse"}
TOP = 8


@dataclass
class Summary:
    month: str
    attacks: int = 0
    blocked: int = 0
    bans: int = 0
    attackers: set[str] = field(default_factory=set)
    kinds: Counter = field(default_factory=Counter)
    paths: Counter = field(default_factory=Counter)
    days: Counter = field(default_factory=Counter)
    weaknesses: Counter = field(default_factory=Counter)


def read_events(path: Path) -> Iterator[dict]:
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict) and isinstance(event.get("time"), str):
                yield event


def summarize(events: Iterable[dict], month: str) -> Summary:
    summary = Summary(month)
    for event in events:
        if not event["time"].startswith(month):
            continue
        kind, action = str(event.get("kind", "")), str(event.get("action", ""))
        if kind == "ban":
            summary.bans += action == "banned"
            continue
        if kind in WEAKNESS_KINDS:
            summary.weaknesses[kind] += 1
            continue
        summary.attacks += 1
        summary.blocked += action == "blocked" or event.get("detail") == "login-locked"
        summary.kinds[kind] += 1
        summary.paths[str(event.get("path", "-"))] += 1
        summary.days[event["time"][:10]] += 1
        if event.get("ip") not in (None, "-"):
            summary.attackers.add(str(event["ip"]))
    return summary


def _bars(counter: Counter, label: dict[str, str] | None = None) -> str:
    if not counter:
        return '<p class="empty">مفيش.</p>'
    top = counter.most_common(TOP)
    peak = top[0][1]
    rows = []
    for key, count in top:
        name = html.escape((label or {}).get(key, key))
        width = max(2, round(100 * count / peak))
        rows.append(f'<div class="row"><span class="name">{name}</span><span class="bar">'
                    f'<i style="width:{width}%"></i></span><b>{count:,}</b></div>')
    return "\n".join(rows)


def render(summary: Summary, site: str) -> str:
    month_label = datetime.strptime(summary.month, "%Y-%m").strftime("%m / %Y")
    busiest = summary.days.most_common(1)
    busiest_text = f"أكتر يوم: {busiest[0][0]} ({busiest[0][1]:,} محاولة)" if busiest else ""
    if summary.attacks:
        verdict = (f"الشهر ده وقاء اتعامل مع {summary.attacks:,} محاولة على موقعك، "
                   f"ووقف منهم {summary.blocked:,} قبل ما يوصلوا للكود أو لقاعدة البيانات.")
    else:
        verdict = "الشهر ده مفيش ولا محاولة هجوم اتسجلت على موقعك."
    weak = "".join(f"<li>{html.escape(KIND_AR.get(k, k))}</li>" for k in summary.weaknesses) or "<li>مفيش.</li>"
    return f"""<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>تقرير وقاء: {html.escape(site)} {month_label}</title>
<style>
body{{font-family:"Segoe UI",Tahoma,"Noto Sans Arabic",sans-serif;color:#14171c;max-width:760px;margin:40px auto;
padding:0 24px;line-height:1.7}}
h1{{font-size:26px;margin:0}}.sub{{color:#5b6470;margin:4px 0 28px}}
.verdict{{font-size:18px;border-inline-start:4px solid #0f7b5f;padding:8px 16px;background:#f1f7f4}}
.stats{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:28px 0}}
.stat{{border:1px solid #dfe3e8;border-radius:8px;padding:14px}}.stat b{{display:block;font-size:26px}}
.stat span{{color:#5b6470;font-size:13px}}h2{{font-size:18px;margin:32px 0 12px}}
.row{{display:grid;grid-template-columns:220px 1fr 70px;gap:12px;align-items:center;margin:6px 0;font-size:14px}}
.name{{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}.bar{{background:#eef0f3;height:10px;border-radius:5px}}
.bar i{{display:block;height:100%;background:#0f7b5f;border-radius:5px}}b{{font-variant-numeric:tabular-nums}}
.empty{{color:#5b6470}}footer{{margin-top:40px;color:#5b6470;font-size:13px;border-top:1px solid #dfe3e8;padding-top:12px}}
@media print{{body{{margin:0}}}}
</style></head><body>
<h1>تقرير الحماية الشهري</h1>
<p class="sub">{html.escape(site)} · شهر {month_label}</p>
<p class="verdict">{verdict}</p>
<div class="stats">
<div class="stat"><b>{summary.attacks:,}</b><span>محاولة هجوم</span></div>
<div class="stat"><b>{summary.blocked:,}</b><span>اتوقفت</span></div>
<div class="stat"><b>{len(summary.attackers):,}</b><span>عنوان مختلف حاول</span></div>
<div class="stat"><b>{summary.bans:,}</b><span>عنوان اتحظر مؤقتًا</span></div>
</div>
<h2>نوع المحاولات</h2>
{_bars(summary.kinds, KIND_AR)}
<h2>أكتر الصفحات اللي اتهاجمت</h2>
{_bars(summary.paths)}
<h2>المحاولات على مدار الشهر</h2>
{_bars(Counter(dict(sorted(summary.days.items()))))}
<p class="sub">{busiest_text}</p>
<h2>نقط ضعف في الكود محتاجة تتصلح</h2>
<ul>{weak}</ul>
<footer>اتعمل بواسطة وقاء. التقرير فيه أعداد وأنواع بس: وقاء مبيسجلش اللي المهاجم كتبه ولا بيانات عملائك،
وكل ده فضل على السيرفر بتاعك.</footer>
</body></html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m wiqa.report", description="Arabic monthly report from events_file")
    parser.add_argument("events", type=Path, help="the events_file the middleware writes (JSON lines)")
    parser.add_argument("--month", default=datetime.now().strftime("%Y-%m"), help="YYYY-MM (default: this month)")
    parser.add_argument("--site", default="موقعك", help="site name shown in the report")
    parser.add_argument("-o", "--output", type=Path, default=Path("wiqa-report.html"))
    args = parser.parse_args(argv)
    try:
        datetime.strptime(args.month, "%Y-%m")
    except ValueError:
        parser.error("--month must look like 2026-12")
    if not args.events.exists():
        parser.error(f"no events file at {args.events}")
    summary = summarize(read_events(args.events), args.month)
    args.output.write_text(render(summary, args.site), encoding="utf-8")
    print(f"{args.output}: {summary.attacks} attempts, {summary.blocked} blocked")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
