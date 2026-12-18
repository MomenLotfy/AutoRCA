"""
collectors/git_collector.py
-----------------------------------------------------------------------------
Collector حقيقي — بيشغّل git فعليًا على repository حقيقي على القرص، وبيرجّع
نص diff حقيقي (مش نص مكتوب يدويًا). ده الفرق الجوهري بين demo_run.py
(نصوص ثابتة) وبين AutoRCA الحقيقي (بيانات حية من مصدرها).

نطاق هذا الـ Collector محدود عمدًا لـ Git المحلي (subprocess) — وليس GitHub
API عن بعد. الوصول لـ commits/diffs عبر GitHub API (لمستودعات بعيدة بدون
نسخة محلية) مسجّل في TECHNICAL_DEBT.md كخطوة تالية، وليس متاحًا هنا لأنه
يحتاج مصادقة (auth) وشبكة غير متوفرة في بيئة التنفيذ الحالية.

حد أمان (security boundary): قيمة الـ commit بتيجي من المستخدم (CLI أو
/api/analyze)، فأي قيمة بتوصل لـ git لازم تعدي على validate_commit_ref قبل
ما تتحوّل لـ argv. القيمة اللي بتبدأ بـ "-" git بيفسرها كـ option مش كـ
revision، وده كان بيسمح بحاجات زي --output=<path> إن git يكتب ملف خارج أي
مسار مسموح. التحقق هنا بيحصر القيمة في أشكال الـ revision المعروفة، وبيتم
تمريرها بعد فاصل الخيارات "--" كطبقة تانية.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

# أقصى طول معقول لاسم ref (git نفسه بيحدد أسماء الـ refs بـ 1024 بايت،
# وأسماء الفروع العملية أقصر بكثير).
MAX_REF_LENGTH = 255

# الأشكال المسموحة: SHA كامل أو مختصر (hex)، واسم ref عادي زي main أو
# origin/main أو v1.2.3، وصيغ git المعروفة للوصول للأب: HEAD~1 و HEAD^2.
# أول حرف لازم يكون حرفًا أو رقمًا، فمفيش قيمة تبدأ بـ "-" من الأساس.
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._/@^~+-]*$")


class GitCollectorError(RuntimeError):
    """تُرفع عند أي فشل في تنفيذ git نفسه (مسار غير صالح، commit غير موجود...)."""


class GitRefValidationError(GitCollectorError):
    """
    تُرفع لما قيمة الـ commit/ref نفسها تكون غير صالحة (مش لما git يفشل).
    مستقلة عن GitCollectorError العادي عشان طبقات فوق تقدر تفرّق بين
    "مدخل المستخدم غلط" و"الـ repository مفيهوش الـ commit ده".
    """


def validate_commit_ref(value: str) -> str:
    """
    بتتحقق من قيمة commit/ref قبل ما تتحوّل لأي argv، وبترجّع القيمة
    المنظّفة (بدون مسافات حوالين). بترمي GitRefValidationError لو القيمة
    ممكن git يفسّرها كـ option أو لو خارجة عن أشكال الـ revision المعروفة.
    """
    if not isinstance(value, str):
        raise GitRefValidationError(
            f"قيمة الـ commit لازم تكون نص، وصلت: {type(value).__name__}."
        )

    ref = value.strip()
    if not ref:
        raise GitRefValidationError("قيمة الـ commit فاضية — اكتب SHA أو اسم ref صحيح.")
    if len(ref) > MAX_REF_LENGTH:
        raise GitRefValidationError(
            f"قيمة الـ commit أطول من {MAX_REF_LENGTH} حرف — مرفوضة."
        )
    if ref.startswith("-"):
        raise GitRefValidationError(
            f"قيمة الـ commit مرفوضة: '{ref}'. القيم اللي بتبدأ بـ '-' بيتعامل "
            "معاها git كـ option مش كـ commit، وده ممنوع."
        )
    if not _SAFE_REF_RE.match(ref):
        raise GitRefValidationError(
            f"قيمة الـ commit مرفوضة: '{ref}'. المسموح SHA (hex) أو اسم ref "
            "زي main / origin/main / v1.2.3 / HEAD~1 / HEAD^2، بحروف "
            "A-Z a-z 0-9 و . _ / @ ^ ~ + - بس."
        )
    if ".." in ref:
        raise GitRefValidationError(
            f"قيمة الـ commit مرفوضة: '{ref}'. صيغة النطاق '..' مش مدعومة هنا — "
            "مرّر commit واحد."
        )
    if ref.endswith(".lock"):
        raise GitRefValidationError(
            f"قيمة الـ commit مرفوضة: '{ref}'. الأسماء المنتهية بـ .lock محجوزة في git."
        )
    return ref


class GitCollector:
    """
    يُنشأ بمسار repository محلي واحد. لا يحتفظ بأي حالة بين استدعاءات
    collect_diff المتعددة — كل استدعاء عملية git مستقلة.
    """

    def __init__(self, repo_path: str) -> None:
        resolved = Path(repo_path).resolve()
        if not resolved.exists():
            raise GitCollectorError(f"المسار غير موجود: {resolved}")
        if not (resolved / ".git").exists():
            raise GitCollectorError(f"المسار ليس git repository: {resolved}")
        self.repo_path = str(resolved)

    def collect_diff(self, commit: str | None = None) -> str:
        """
        لو commit اتحدد: بيرجّع الـ diff الخاص بيه فقط (git show <commit>).
        لو مفيش commit: بيرجّع diff آخر commit في الـ history (HEAD~1..HEAD)
        — أقرب افتراض معقول لـ "آخر تغيير أدى للفشل" لما مفيش commit محدد صراحة.

        قيمة commit بتتحقق قبل ما تتحوّل لـ argv، وأي قيمة غير None بتمر على
        validate_commit_ref — حتى "" والمسافات، اللي كانت زمان بتسقط على مسار
        الـ default بدل ما تترفض. مفيش str() تحويل قبل التحقق.

        --no-ext-diff و --no-textconv موجودين في المسارين (الـ default والـ
        commit) عشان أي external diff driver أو textconv متعرّف في إعدادات
        الـ repository نفسه ما يتنفّذش في الحالتين، و "--" بيقفل مسار الـ pathspec.
        """
        if commit is None:
            args = [
                "git", "-C", self.repo_path, "diff",
                "--no-ext-diff", "--no-textconv", "HEAD~1", "HEAD",
            ]
        else:
            ref = validate_commit_ref(commit)
            args = [
                "git", "-C", self.repo_path, "show", "--format=",
                "--no-ext-diff", "--no-textconv", ref, "--",
            ]

        result = subprocess.run(args, capture_output=True, text=True)
        if result.returncode != 0:
            raise GitCollectorError(
                f"فشل تنفيذ git diff (commit={commit!r}): {result.stderr.strip()}"
            )
        if not result.stdout.strip():
            raise GitCollectorError(
                f"git رجّع diff فاضي (commit={commit!r}) — تأكد إن الـ commit موجود "
                "وفيه تغييرات فعلية."
            )
        return result.stdout

    def resolve_commit_sha(self, ref: str = "HEAD") -> str:
        """بيحوّل ref صالح لـ commit SHA كامل. بيرمي GitRefValidationError لو الـ ref نفسه غير صالح."""
        safe_ref = validate_commit_ref(ref)
        result = subprocess.run(
            ["git", "-C", self.repo_path, "rev-parse", "--verify", safe_ref],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise GitCollectorError(f"فشل تحديد commit sha لـ '{safe_ref}': {result.stderr.strip()}")
        return result.stdout.strip()

    def resolve_branch(self) -> str:
        result = subprocess.run(
            ["git", "-C", self.repo_path, "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            raise GitCollectorError(f"فشل تحديد اسم الـ branch: {result.stderr.strip()}")
        return result.stdout.strip()
