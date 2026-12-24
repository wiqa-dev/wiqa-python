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
    "command-injection": {
        "ar": "كلام اليوزر غيّر شكل أمر بيتنفذ على السيرفر ({detail}) في {location}. "
              "المهاجم يقدر يشغّل أي أمر على السيرفر: يقرا ملفات، يمسح، أو ياخد تحكم كامل.",
        "en": "User input changed the shape of a command run on the server ({detail}) in {location}. "
              "An attacker can run any command: read files, delete data or take over the server.",
        "fix_ar": "متستخدمش shell=True ولا os.system مع كلام اليوزر. ابعت الأمر كـ list: "
                  "subprocess.run([\"convert\", name]) ، ولو لازم shell استخدم shlex.quote(). "
                  "ولو اليوزر بيبعت اسم ملف حط \"--\" قبله عشان مايتقريش كـ option.",
    },
    "path-traversal": {
        "ar": "كلام اليوزر خلّى مسار ملف يطلع برا الفولدر المسموح ({detail}) في {location}. "
              "المهاجم يقدر يقرا ملفات زي .env أو /etc/passwd، أو يكتب ويمسح ملفات مش بتاعته.",
        "en": "User input made a file path leave the intended folder ({detail}) in {location}. "
              "An attacker can read files such as .env or /etc/passwd, or write and delete files.",
        "fix_ar": "خد اسم الملف بس: os.path.basename(name)، وبعد ما تبني المسار اتأكد إنه لسه جوه الفولدر: "
                  "Path(base, name).resolve().is_relative_to(Path(base).resolve()). "
                  "والأحسن تخزّن الملفات بـ id من عندك مش بالاسم اللي اليوزر بعته.",
    },
    "idor": {
        "ar": "المستخدم طلب سجل برقمه وطلع مش بتاعه ({detail}) في {location}. "
              "ده معناه إن أي حد يقدر يغيّر الرقم في الرابط ويشوف أو يعدّل بيانات غيره.",
        "en": "The user asked for a record by its id and it belongs to someone else ({detail}) in {location}. "
              "Anyone can change the id in the URL and read or change other users' data.",
        "fix_ar": "ضيف صاحب السجل في الـ query نفسها: find_one({\"_id\": id, \"owner_id\": user.id}) "
                  "أو .filter(id=id, owner=request.user)، وارجع 404 لو مالقيتوش.",
    },
    "brute-force": {
        "ar": "محاولات دخول غلط كتير ورا بعض من نفس العنوان على {location} ({detail}). "
              "ده شكل تخمين باسوردات (brute force).",
        "en": "Many failed sign-in attempts in a row from one address on {location} ({detail}). "
              "This looks like password guessing (brute force).",
        "fix_ar": "فعّل login_limit في وِقاء، واستخدم باسوردات قوية، ويفضّل تضيف تأكيد بخطوتين (2FA) "
                  "ورسالة خطأ واحدة للإيميل والباسورد الغلط.",
    },
    "error-leak": {
        "ar": "صفحة الخطأ (5xx) على {location} بتطلّع تفاصيل من جوه الكود ({detail}): أسماء ملفات، queries، "
              "وأحيانًا أسرار. ده بيسهّل على المهاجم يعرف يضرب منين.",
        "en": "The error page (5xx) on {location} shows internal details ({detail}): file names, queries, "
              "sometimes secrets. It tells an attacker where to aim.",
        "fix_ar": "اقفل DEBUG في production، وسجّل الخطأ في اللوج بس، وارجع للمستخدم رسالة عامة. "
                  "في block وِقاء بتبدّل الصفحة دي برسالة عامة ورقم مرجع.",
    },
    "misconfig": {
        "ar": "إعداد خطر في التطبيق ({detail}).",
        "en": "Risky application setting ({detail}).",
        "fix_ar": "cookie الجلسة لازم HttpOnly وSecure؛ CORS مع credentials لازم يحدد مواقع بعينها مش * ولا null؛ "
                  "وDEBUG لازم يبقى False في production.",
    },
    "unsafe-deserialization": {
        "ar": "بيانات جاية من اليوزر اتفكّت بـ {location} ({detail}). ده معناه إن المهاجم يقدر يشغّل أي كود على السيرفر "
              "بمجرد ما يبعت بيانات متصممة.",
        "en": "Data from the user was deserialized with {location} ({detail}). An attacker can run any code on the "
              "server just by sending crafted data.",
        "fix_ar": "متستخدمش pickle مع أي حاجة جاية من برا، استخدم JSON. وفي YAML استخدم yaml.safe_load بس. "
                  "ولو محتاج تخزن حاجة في cookie استخدم توقيع (itsdangerous) مع JSON.",
    },
    "template-injection": {
        "ar": "كلام اليوزر بقى جزء من كود القالب نفسه ({location})، يعني أي وسم يكتبه بيتنفذ على السيرفر.",
        "en": "User text became part of the template code itself ({location}), so any tag typed in it runs on the server.",
        "fix_ar": "ابعت كلام اليوزر كقيمة للقالب: render_template_string('أهلا {{ name }}', name=name)، ومتلزقوش في نص القالب.",
    },
    "xml-external-entity": {
        "ar": "ملف XML بيطلب من السيرفر يقرا ملف أو عنوان من برا ({location}). كده المهاجم يقدر يقرا ملفات السيرفر.",
        "en": "An XML document asks the server to read an outside file or address ({location}), which can expose server files.",
        "fix_ar": "اقرا الـ XML بـ etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False) أو بمكتبة defusedxml.",
    },
    "weak-password-hash": {
        "ar": "الباسورد اللي اليوزر بعته اتعمله hash بـ {detail}. ده hash سريع، ولو الداتابيز اتسربت الباسوردات هتتكسر في ساعات.",
        "en": "The password from the request was hashed with {detail}, a fast hash. If the database leaks, "
              "the passwords are cracked in hours.",
        "fix_ar": "استخدم bcrypt أو argon2 (passlib أو pwdlib)، أو Django password hashers. "
                  "ولما اليوزر يدخل صح، اعمل rehash للباسورد القديم بالطريقة الجديدة.",
    },
    "jwt-misuse": {
        "ar": "إعداد JWT خطر ({detail}). المهاجم ممكن يزوّر توكن ويدخل بأي حساب، حتى الأدمن.",
        "en": "Risky JWT setting ({detail}). An attacker may forge a token and sign in as anyone, admin included.",
        "fix_ar": "خلّي الـ secret عشوائي وطويل (32 بايت أو أكتر: secrets.token_urlsafe(48)) وفي متغير بيئة، "
                  "ومتقفلش verify_signature أبدًا، وحدد algorithms=[\"HS256\"] من غير \"none\".",
    },
    "ssrf": {
        "ar": "رابط أو host جاي من اليوزر خلّى السيرفر يتصل بعنوان داخلي ({detail}). "
              "المهاجم يقدر يوصل لخدمات جوه السيرفر أو الشبكة، أو يسرق مفاتيح السحابة من الـ metadata.",
        "en": "A URL or host from the user made the server connect to an internal address ({detail}). "
              "An attacker can reach internal services or steal cloud credentials from the metadata service.",
        "fix_ar": "اسمح بس بالـ hosts اللي محتاجها (allowlist)، وارفض أي عنوان داخلي بعد ما الـ DNS يتحل، "
                  "واقفل الـ redirects في الطلب (follow_redirects=False) أو افحص كل redirect.",
    },
    "malicious-upload": {
        "ar": "ملف اترفع في {location} مش زي ما بيقول عن نفسه ({detail}): جواه صفحة أو سكريبت أو كود سيرفر. "
              "لو اتفتح من موقعك ممكن يسرق حساب اللي فتحه، أو يشتغل على السيرفر.",
        "en": "A file uploaded in {location} is not what it claims to be ({detail}): it holds a page, a script or "
              "server code. Opened from your site it can take over the viewer's account or run on the server.",
        "fix_ar": "اسمح بأنواع محددة بس وافحص محتوى الملف مش اسمه، وسمّي الملف باسم عشوائي من عندك، "
                  "واعرض الملفات المرفوعة من دومين تاني أو بـ Content-Disposition: attachment.",
    },
    "cross-site-request": {
        "ar": "موقع تاني خلّى متصفح مستخدم مسجل دخول يبعت طلب بيغيّر حاجة هنا ({detail}). "
              "لو مقصود، ده هجوم CSRF: المستخدم بيعمل حاجة من غير ما يعرف.",
        "en": "Another site made a signed-in user's browser send a request that changes something here ({detail}). "
              "If not intended, this is CSRF: the user acts without knowing.",
        "fix_ar": "لو ده تكامل حقيقي (بوابة دفع مثلًا) ضيف الموقع في trusted_origins. "
                  "وإلا خلّي الكوكيز SameSite=Lax، واستخدم CSRF token أو توكن في الـ Authorization header.",
    },
    "open-redirect": {
        "ar": "التطبيق كان هيحوّل الزائر لموقع تاني اختاره اللي باعت الطلب ({detail}). المهاجم يبعت رابط لموقعك "
              "الحقيقي يودّي الضحية على نسخة مزيفة منه، أو يسرق كود تسجيل الدخول.",
        "en": "The app was about to send the visitor to another site that the request chose ({detail}). An attacker "
              "sends a link to your real site that lands the victim on a fake copy of it, or steals a sign-in code.",
        "fix_ar": "حوّل بس لمسارات جوه موقعك (لازم تبدأ بـ / ومش بـ // أو /\\)، أو قارن العنوان بقايمة مواقع مسموحة. "
                  "لو في موقع خارجي لازم تحوّل له حطه في redirect_hosts.",
    },
    "mass-assignment": {
        "ar": "الطلب بعت قيمة لحقل حساس ({detail}) والتطبيق حفظها في الداتابيز زي ما هي. كده أي مستخدم يقدر يدّي "
              "نفسه صلاحيات أدمن أو رصيد أو يأكد حسابه من غير ما يأكده.",
        "en": "The request sent a value for a sensitive field ({detail}) and the app saved it as is. Any user can "
              "make themselves an admin, add balance, or mark their account verified.",
        "fix_ar": "متحفظش الـ body كله (User(**data) أو update(data)). اختار الحقول اللي المستخدم مسموح له يغيّرها "
                  "بالاسم (name, email...) وسيب الحقول الحساسة السيرفر هو اللي يحددها.",
    },
    "second-order-injection": {
        "ar": "نص كان متخزن في الداتابيز (اتكتب في طلب قبل كده) دخل في أمر {location} وغيّر شكله ({detail}). "
              "ده هجوم متأجل: المهاجم خزّنه الأول ومستني التطبيق يستخدمه.",
        "en": "Text stored in the database (written by an earlier request) went into a {location} statement and "
              "changed its structure ({detail}). This is a delayed attack: it was saved first and fired when the "
              "app used it.",
        "fix_ar": "اعتبر أي حاجة جاية من الداتابيز زي كلام المستخدم بالظبط: استخدم parameters (? أو %s) دايمًا، "
                  "حتى لو القيمة من الداتابيز بتاعتك.",
    },
    "oversized-input": {
        "ar": "الطلب ده كبير أو متداخل بشكل مش طبيعي ({detail}) لدرجة إنه ميتفحصش كله. المهاجمين بيعملوا كده "
              "عشان يدفنوا الهجمة في آخر الطلب ورا آلاف القيم.",
        "en": "This request is so large or so deeply nested ({detail}) that it cannot be inspected whole. "
              "Attackers do this to bury a payload behind thousands of values.",
        "fix_ar": "حط حد لحجم الطلب في السيرفر (client_max_body_size في nginx أو DATA_UPLOAD_MAX_MEMORY_SIZE في "
                  "Django). لو عندك endpoint بيستقبل بيانات ضخمة فعلًا، استقبلها كملف.",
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
