r"""
redaction/patterns.py
-----------------------------------------------------------------------------
تعريفات الأنماط (patterns) التي يتعرف بها محرك التنقية على الأسرار.

كل قاعدة لها:
- name: اسم ثابت يظهر في العدادات (مش في النص) — لتشخيص ما تم تنقيته.
- token: العنصر البديل مثل [REDACTED:API_KEY]. لا يحتوي أبدًا على القيمة.
- pattern: تعبير نمطي مُجمَّع مسبقًا (compiled) وبحدود كمية صريحة (bounded
  quantifiers) حتى لا يتحول إلى ReDoS على مدخل كبير.
- group: أي مجموعة في النمط تُستبدل (افتراضيًا المطابقة كلها).
- replacer: بديل مخصص (يُستخدم حين نحتاج إبقاء اسم المتغير أو المخطط).

إضافة نمط جديد = إضافة RedactionRule هنا فقط، بدون تعديل المحرك.

قاعدة عامة في هذا الملف: لا يوجد أي تعبير نمطي بكمية غير محدودة على مجموعة
متداخلة (لا `(.+)+` ولا `(\s*)*`)، وكل كمية لها سقف رقمي.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Optional, Tuple

# القيم التي لا تُعد سرًا حتى لو جاءت بعد اسم حقل حساس.
NON_SECRET_VALUES = frozenset(
    {
        "", "true", "false", "null", "none", "nil", "yes", "no", "on", "off",
        "expired", "required", "missing", "empty", "undefined", "string",
        "redacted", "changeme", "placeholder", "unset", "unknown",
        "bearer", "basic", "digest", "token", "password",
    }
)

PLACEHOLDER_PREFIX = "[REDACTED:"


@dataclass(frozen=True)
class RedactionRule:
    """قاعدة تنقية واحدة: نمط + ما يُكتب مكان السر."""

    name: str
    token: str
    pattern: "re.Pattern[str]"
    group: int | str = 0
    replacer: Optional[Callable[["re.Match[str]"], Optional[str]]] = None
    # Necessary-condition literals (Wave 5c): the pattern cannot match
    # unless at least one of these literals is present, so absence
    # provably means zero substitutions and the rule may be skipped.
    # Empty (default) = always run; custom rules keep full-scan cost.
    # Case-insensitive literals are declared lowercase and may skip
    # only on ASCII text (see redactor.py unicode guard).
    prefilter: Tuple[str, ...] = ()
    prefilter_case_insensitive: bool = False


def looks_like_secret(value: str) -> bool:
    """
    فحص تحفظي لقيمة حقل حساس: يرفض القيم القصيرة، والقيم الشائعة غير السرية،
    والقيم الرقمية القصيرة (أرقام منافذ/أحجام)، والقيم المنقّاة سابقًا.
    """
    candidate = value.strip().strip("\"'")
    if not candidate:
        return False
    if candidate.startswith(PLACEHOLDER_PREFIX):
        return False
    if candidate.lower() in NON_SECRET_VALUES:
        return False
    if candidate.isdigit() and len(candidate) < 8:
        return False
    return len(candidate) >= 4


def looks_like_opaque_credential(value: str, min_length: int = 8) -> bool:
    """
    فحص تحفظي لاعتماد مجهول (Bearer / Basic): لازم يكون بطول معقول وفيه رقم
    أو رمز من رموز الترميز الشائعة. كلمة إنجليزية عادية زي "authentication"
    أو "understanding" مش هتعدي، وده اللي بيقلل false positives.
    """
    candidate = value.strip()
    if len(candidate) < min_length:
        return False
    if candidate.startswith(PLACEHOLDER_PREFIX):
        return False
    return any(ch.isdigit() for ch in candidate) or any(
        ch in "+/=_-." for ch in candidate
    )


def looks_like_base64_credential(value: str) -> bool:
    """فحص تحفظي لاعتماد Basic: base64 فيه رقم أو + أو / أو =."""
    candidate = value.strip()
    if len(candidate) < 8:
        return False
    if candidate.startswith(PLACEHOLDER_PREFIX):
        return False
    return any(ch.isdigit() or ch in "+/=" for ch in candidate)


# مراجع متغيرات البيئة: القيمة هنا اسم متغير مش سر، والاستثناء محدود ومقصود
# عشان ما نكسرش كود سليم زي secret = os.environ["SECRET_KEY"]. أي شكل تاني
# بيفضل fail-closed (بيتنقى). الأسرار الحقيقية اللي جوه الأقواس بتتنقى بقواعدها
# الخاصة (aws_access_key_id / api_key / jwt ...) اللي بتتنفذ قبل قاعدة الإسناد.
_REFERENCE_PREFIXES = (
    "os.environ[",
    "os.environ.get(",
    "os.environ.setdefault(",
    "os.getenv(",
    "environ[",
    "environ.get(",
    "getenv(",
    "System.getenv(",
    "process.env.",
    "process.env[",
    "import.meta.env.",
    "env[",
    "env.get(",
)


def looks_like_reference(value: str) -> bool:
    """
    True لو القيمة مرجع لمتغير بيئة مش قيمة سر.

    الشرط إن البادئة معروفة بالكامل، زي os.environ[ أو os.getenv( أو
    process.env. — القيمة اللي بتلتقطها القاعدة بتبقى مقطوعة عند علامة
    التنصيص، فالبادئة نفسها هي اللي بتتفحص.
    """
    candidate = value.strip().strip("\"'")
    if not candidate:
        return False
    return any(candidate.startswith(prefix) for prefix in _REFERENCE_PREFIXES)


def _replace_value_of_assignment(match: "re.Match[str]") -> Optional[str]:
    """يستبدل قيمة الإسناد فقط، ويحتفظ باسم المتغير والمساواة كما هي."""
    value = match.group("value")
    if looks_like_reference(value):
        return None
    if not looks_like_secret(value):
        return None
    return f"{match.group('prefix')}{ASSIGNMENT_TOKEN}"


ASSIGNMENT_TOKEN = "[REDACTED:SECRET]"

# اسم حقل حساس، مع بادئة/لاحقة محدودة حتى يغطي SECRET_KEY وAWS_SECRET_ACCESS_KEY
# وDB_PASSWORD وapiKey وclient_secret وما شابه.
_SENSITIVE_KEY = (
    r"\b[A-Za-z0-9_.-]{0,40}"
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key"
    r"|private[_-]?key|client[_-]?secret|auth[_-]?key|credential)s?"
    r"[A-Za-z0-9_.-]{0,20}"
)


DEFAULT_RULES: Tuple[RedactionRule, ...] = (
    # 1) المفاتيح الخاصة (PEM) ما بقتش قاعدة نمطية: ليها ماسح مخصص في
    #    redaction/private_keys.py، لأن أي سقف على طول النمط كان بيسمح
    #    بظهور باقي المفتاح. الماسح ده بيتنفّذ قبل القواعد دي.
    # 2) بيانات دخول داخل URL: المخطط والمستخدم يفضلوا، كلمة السر تتنقى.
    RedactionRule(
        name="url_credentials",
        prefilter=("://",),
        token="[REDACTED:PASSWORD]",
        pattern=re.compile(
            r"(?P<prefix>[A-Za-z][A-Za-z0-9+.-]{0,20}://[^\s/:@]{1,64}:)"
            r"(?P<password>[^\s/@]{1,128})@"
        ),
        replacer=lambda m: (
            None
            if m.group("password").startswith(PLACEHOLDER_PREFIX)
            else f"{m.group('prefix')}[REDACTED:PASSWORD]@"
        ),
    ),
    # 3) ترويسة Authorization بأي مخطط (Bearer / Basic / Token / Digest).
    RedactionRule(
        name="authorization_header",
        prefilter=("authorization",),
        prefilter_case_insensitive=True,
        token="[REDACTED:TOKEN]",
        pattern=re.compile(
            r"(?i)(?P<prefix>authorization[\"']?\s*[:=]\s*[\"']?"
            r"(?:bearer|basic|token|digest)\s+)"
            r"(?P<credential>[A-Za-z0-9._~+/=-]{6,512})"
        ),
        replacer=lambda m: f"{m.group('prefix')}{'[REDACTED:TOKEN]'}",
    ),
    # 4) Bearer في أي مكان (لوج، traceback، رسالة خطأ).
    RedactionRule(
        name="bearer_token",
        prefilter=("bearer",),
        prefilter_case_insensitive=True,
        token="[REDACTED:TOKEN]",
        pattern=re.compile(r"(?i)(?P<prefix>\bbearer\s+)(?P<credential>[A-Za-z0-9._~+/=-]{8,512})"),
        replacer=lambda m: (
            f"{m.group('prefix')}[REDACTED:TOKEN]"
            if looks_like_opaque_credential(m.group("credential"))
            else None
        ),
    ),
    # 5) Basic base64.
    RedactionRule(
        name="basic_token",
        prefilter=("basic",),
        prefilter_case_insensitive=True,
        token="[REDACTED:TOKEN]",
        pattern=re.compile(r"(?i)(?P<prefix>\bbasic\s+)(?P<credential>[A-Za-z0-9+/=]{8,512})"),
        replacer=lambda m: (
            f"{m.group('prefix')}[REDACTED:TOKEN]"
            if looks_like_base64_credential(m.group("credential"))
            else None
        ),
    ),
    # 6) JWT.
    RedactionRule(
        name="jwt",
        prefilter=("eyJ",),
        token="[REDACTED:JWT]",
        pattern=re.compile(
            r"\beyJ[A-Za-z0-9_-]{5,200}\.[A-Za-z0-9_-]{5,400}\.[A-Za-z0-9_-]{5,400}\b"
        ),
    ),
    # 7) AWS access key id.
    RedactionRule(
        name="aws_access_key_id",
        prefilter=("AKIA", "ASIA", "ABIA", "ACCA", "AGPA", "AIDA", "AIPA", "ANPA", "ANVA", "AROA"),
        token="[REDACTED:AWS_ACCESS_KEY_ID]",
        pattern=re.compile(
            r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA)[A-Z0-9]{16}\b"
        ),
    ),
    # 8) AWS secret access key صريح (قبل القاعدة العامة للإسناد).
    RedactionRule(
        name="aws_secret_access_key",
        prefilter=("aws_secret_access_key",),
        prefilter_case_insensitive=True,
        token="[REDACTED:AWS_SECRET_ACCESS_KEY]",
        pattern=re.compile(
            r"(?i)(?P<prefix>aws_secret_access_key[\"']?\s*[:=]\s*[\"']?)"
            r"(?P<credential>[A-Za-z0-9/+=]{20,128})"
        ),
        replacer=lambda m: f"{m.group('prefix')}{'[REDACTED:AWS_SECRET_ACCESS_KEY]'}",
    ),
    # 9) GitHub tokens.
    RedactionRule(
        name="github_token",
        prefilter=("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
        token="[REDACTED:GITHUB_TOKEN]",
        pattern=re.compile(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b"
        ),
    ),
    # 10) مفاتيح مزودين شائعة (OpenAI / Stripe / Slack / Google / SendGrid).
    RedactionRule(
        name="api_key",
        prefilter=("sk-", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "xox", "AIza", "SG."),
        token="[REDACTED:API_KEY]",
        pattern=re.compile(
            r"(?:\bsk-[A-Za-z0-9_-]{20,200}\b"
            r"|\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,200}\b"
            r"|\bxox[abposr]-[A-Za-z0-9-]{10,200}\b"
            r"|\bAIza[0-9A-Za-z_-]{30,60}\b"
            r"|\bSG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}\b)"
        ),
    ),
    # 11) إسناد قيمة لحقل حساس: KEY=value / "password": "value" / token: value
    #     في .env وJSON وYAML وملفات الإعداد وداخل الـ diffs.
    RedactionRule(
        name="secret_assignment",
        prefilter=("password", "passwd", "pwd", "secret", "token", "api", "access", "private", "auth", "credential"),
        prefilter_case_insensitive=True,
        token=ASSIGNMENT_TOKEN,
        pattern=re.compile(
            r"(?i)(?P<prefix>" + _SENSITIVE_KEY + r"[\"']?\s*[:=]\s*[\"']?)"
            r"(?P<value>[^\s\"',;\n]{1,512})"
        ),
        replacer=_replace_value_of_assignment,
    ),
)
