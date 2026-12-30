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

import contextlib
import os
import re
import stat
import os
import random
import signal
import subprocess
import threading
import time
import tempfile
from typing import Dict, Optional, Sequence, Tuple

from access import AuthorizedDir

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


# مهل التنفيذ: git ما بيعيش أكتر من كده في أي استدعاء.
GIT_TIMEOUT_SECONDS = 30
GIT_RETRY_ATTEMPTS = 2
GIT_RETRY_BASE_SECONDS = 0.1
GIT_RETRY_JITTER_SECONDS = 0.05
_TERMINATION_GRACE_SECONDS = 2.0
_GIT_TERMINATION_FAILED = "git process group could not be terminated"

# TD-011 (Wave 5a): registry of live git subprocesses. Holds Popen
# objects, never bare PIDs, so a recycled PID can never be signalled by
# mistake. Every spawn registers; every exit path unregisters.
_REGISTRY_LOCK = threading.Lock()
_LIVE_PROCESSES = set()


def _register_process(process) -> None:
    with _REGISTRY_LOCK:
        _LIVE_PROCESSES.add(process)


def _unregister_process(process) -> None:
    with _REGISTRY_LOCK:
        _LIVE_PROCESSES.discard(process)


def live_subprocess_count() -> int:
    with _REGISTRY_LOCK:
        return len(_LIVE_PROCESSES)


def terminate_all_subprocesses():
    """Terminate every registered git process group, with verification.

    Returns (terminated, failures). A process counts as terminated only
    when _terminate_process_group verified its group is gone (an
    already-dead group verified gone counts; an unverifiable one is a
    failure, never a claim). Safe to call concurrently with
    register/unregister: the snapshot is taken under the lock, the
    termination itself runs outside it.
    """
    with _REGISTRY_LOCK:
        snapshot = list(_LIVE_PROCESSES)
    terminated = 0
    failures = 0
    for process in snapshot:
        try:
            verified = _terminate_process_group(process)
        except Exception:  # noqa: BLE001 - a failure is reported, not hidden
            verified = False
        if verified:
            terminated += 1
            _unregister_process(process)
        else:
            failures += 1
    return terminated, failures

# أقصى حجم لملف gitfile (ملف .git اللي بيشاور على git dir تاني).
MAX_GITFILE_BYTES = 4096

# كل رسائل الـcollector بلا أي مسار: الخطأ بيوصف الحالة، مش المكان.
_NOT_A_REPOSITORY = "The path is not a Git repository."
_UNREADABLE_METADATA = "The Git repository metadata could not be read."
_GIT_DIR_OUTSIDE = "The Git directory is outside the directories this tool may read."
_WORKTREE_REFUSED = (
    "This repository is a Git worktree whose Git directory is outside the allowed "
    "directories. Add that Git directory to AUTORCA_GIT_DIRS to allow it."
)
_ALTERNATES_REFUSED = "This repository uses an objects alternates file, which is not allowed."
_GIT_FAILED = "git could not complete the request."
_GIT_TIMEOUT = "git did not finish within the time limit."
_EMPTY_DIFF = "git returned an empty diff for this commit."
_GIT_DIR_CHANGED = (
    "The Git directory changed after it was verified; the request is refused."
)

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_PATH = getattr(os, "O_PATH", 0)


def _configured_git_dirs(env: Dict[str, str]) -> Tuple[str, ...]:
    """
    `AUTORCA_GIT_DIRS`: مسارات git إضافية مسموحة صريحة (worktrees الشرعية)،
    مفصولة بـ`os.pathsep`. كل مسار لازم يكون موجود ودليل حقيقي.
    """
    raw = (env.get("AUTORCA_GIT_DIRS") or "").strip()
    if not raw:
        return ()
    allowed = []
    for part in raw.split(os.pathsep):
        candidate = part.strip()
        if not candidate:
            continue
        if not os.path.isabs(candidate):
            raise GitCollectorError("Every AUTORCA_GIT_DIRS entry must be an absolute path.")
        real = os.path.realpath(candidate)
        if not os.path.isdir(real):
            raise GitCollectorError("Every AUTORCA_GIT_DIRS entry must be an existing directory.")
        allowed.append(real)
    return tuple(dict.fromkeys(allowed))


def _is_inside(path: str, boundaries: Sequence[str]) -> bool:
    real = os.path.realpath(path)
    for boundary in boundaries:
        if real == boundary:
            return True
        prefix = "/" if boundary == "/" else boundary + "/"
        if real.startswith(prefix):
            return True
    return False


class GitCollector:
    """
    يُنشأ بـ`AuthorizedDir` واحد من `AccessPolicy.open_dir()` — مش بمسار.
    كل استدعاء git مستقل: بيئة معزولة، cwd مثبّت على الـfd، تحقق من هوية
    المستودع بعد التشغيل، ورفض worktrees وalternates افتراضيًا.
    """

    def __init__(self, repo_dir: AuthorizedDir, *, env: Optional[Dict[str, str]] = None) -> None:
        if not isinstance(repo_dir, AuthorizedDir):
            raise TypeError(
                "GitCollector needs an AuthorizedDir from AccessPolicy.open_dir()."
            )
        self._dir = repo_dir
        self.repo_path = repo_dir.real_path
        self._root = repo_dir.root
        source_env = dict(os.environ if env is None else env)
        self._extra_git_dirs = _configured_git_dirs(source_env)
        # HOME مؤقت: git مش هيقرأ أي إعداد شخصي، ومفيش ملفات بتتكتب في بيت المستخدم.
        self._home = tempfile.TemporaryDirectory(prefix="autorca-git-home-")
        self._env = self._build_env(source_env)
        self._cwd, self._cwd_is_pinned = self._pin_cwd()
        self._git_dir, self._bare = self._locate_git_dir()
        # هوية الـgit dir (dev/ino) من الـfd نفسه: كل أمر git بيتحقق منها
        # قبل التشغيل، فأي تبديل بعد البناء بيترفض.
        self._git_dir_identity = self._git_dir_stat()
        self._refuse_alternates()
        self._verify_identity()

    # ------------------------------------------------------------------
    # الإعداد
    # ------------------------------------------------------------------
    def _build_env(self, source: Dict[str, str]) -> Dict[str, str]:
        """
        بيئة من الصفر: مفيش أي `GIT_*` موروث، فـGIT_DIR / GIT_WORK_TREE /
        GIT_ALTERNATE_OBJECT_DIRECTORIES / GIT_EXTERNAL_DIFF مش موجودين أصلًا.
        """
        return {
            "PATH": source.get("PATH") or "/usr/local/bin:/usr/bin:/bin",
            "HOME": self._home.name,
            "TMPDIR": self._home.name,
            "LANG": "C",
            "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ASKPASS": "/bin/true",
            "GIT_PAGER": "cat",
            "PAGER": "cat",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_ADVICE": "0",
        }

    def _pin_cwd(self) -> Tuple[str, bool]:
        """
        تثبيت الـcwd على الـfd نفسه: `/proc/self/fd/<fd>` على لينكس. على ماك
        (`/dev/fd` غير مؤكد) بنرجع للمسار مع إعادة تحقق فورية، وده موثّق كحد.
        """
        if _O_PATH:
            pinned = f"/proc/self/fd/{self._dir.fd}"
            if os.path.isdir(pinned):
                return pinned, True
        return self.repo_path, False

    # ------------------------------------------------------------------
    # فحص الميتاداتا عبر الـfd (مش بالنص)
    # ------------------------------------------------------------------
    def _open_entry(self, name: str, flags: int = _O_PATH | _O_NOFOLLOW | _O_CLOEXEC) -> Optional[int]:
        try:
            return os.open(name, flags, dir_fd=self._dir.fd)
        except FileNotFoundError:
            return None
        except OSError:
            raise GitCollectorError(_UNREADABLE_METADATA) from None

    def _open_child(self, parent_fd: int, name: str, flags: int) -> Optional[int]:
        try:
            return os.open(name, flags, dir_fd=parent_fd)
        except FileNotFoundError:
            return None
        except OSError:
            raise GitCollectorError(_UNREADABLE_METADATA) from None

    def _boundaries(self) -> Tuple[str, ...]:
        return (os.path.realpath(self._root),) + self._extra_git_dirs

    def _locate_git_dir(self) -> Tuple[str, bool]:
        """
        بيحدد git dir بأمان: فتح `.git` نسبةً لـfd المستودع مع O_NOFOLLOW.

        - دليل → git dir جوه المستودع.
        - ملف (gitfile) → بيتقرأ، والهدف لازم يكون جوه الجذر أو جوه
          `AUTORCA_GIT_DIRS`. الـworktree العادي هدفه برّه، فبيترفض.
        - غياب `.git` → ممكن يكون bare repo (HEAD + objects).
        - symlink أو نوع تاني → رفض.
        """
        entry = self._open_entry(".git")
        if entry is None:
            if self._looks_bare():
                self._assert_allowed(self.repo_path, _GIT_DIR_OUTSIDE)
                return self.repo_path, True
            raise GitCollectorError(_NOT_A_REPOSITORY)

        try:
            info = os.fstat(entry)
            if stat.S_ISDIR(info.st_mode):
                git_dir = os.path.join(self.repo_path, ".git")
                self._assert_allowed(git_dir, _GIT_DIR_OUTSIDE)
                return git_dir, False
            if not stat.S_ISREG(info.st_mode):
                raise GitCollectorError(_NOT_A_REPOSITORY)
        finally:
            os.close(entry)

        target = self._read_gitfile()
        git_dir = target if os.path.isabs(target) else os.path.join(self.repo_path, target)
        self._assert_allowed(git_dir, _WORKTREE_REFUSED)
        return git_dir, False

    def _read_gitfile(self) -> str:
        fd = self._open_entry(".git", os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC)
        if fd is None:
            raise GitCollectorError(_NOT_A_REPOSITORY)
        try:
            raw = os.read(fd, MAX_GITFILE_BYTES)
        finally:
            os.close(fd)

        text = raw.decode("utf-8", errors="replace").strip()
        prefix = "gitdir:"
        if not text.startswith(prefix):
            raise GitCollectorError(_NOT_A_REPOSITORY)
        target = text[len(prefix):].strip()
        if not target or "\x00" in target:
            raise GitCollectorError(_NOT_A_REPOSITORY)
        return target

    def _looks_bare(self) -> bool:
        head = self._open_entry("HEAD")
        if head is None:
            return False
        os.close(head)
        objects = self._open_entry("objects", _O_PATH | _O_NOFOLLOW | _O_CLOEXEC | _O_DIRECTORY)
        if objects is None:
            return False
        os.close(objects)
        return True

    def _assert_allowed(self, git_dir: str, message: str) -> None:
        if not _is_inside(git_dir, self._boundaries()):
            raise GitCollectorError(message)

    def _open_git_dir(self) -> int:
        """فتح git dir للقراءة فقط، بلا تتبّع symlink."""
        try:
            return os.open(self._git_dir, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        except OSError:
            raise GitCollectorError(_UNREADABLE_METADATA) from None

    def _git_dir_stat(self):
        fd = self._open_git_dir()
        try:
            return os.fstat(fd)
        finally:
            os.close(fd)

    @contextlib.contextmanager
    def _pinned_git_dir(self):
        """
        يفتح git dir الآن، ويتحقق إنه نفس الـinode اللي اتحقق منه وقت البناء،
        ويسلّم الـfd لـgit نفسه عبر `/proc/self/fd/<fd>`.

        الفتح بدون O_CLOEXEC عن قصد: الـfd هو اللي بيقفل النافذة — git بيقرأ
        الـinode المثبت، مش المسار. أي تبديل بين البناء والتشغيل بيغيّر
        الـinode → رفض.
        """
        try:
            fd = os.open(self._git_dir, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
        except OSError:
            raise GitCollectorError(_UNREADABLE_METADATA) from None
        try:
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != (
                self._git_dir_identity.st_dev,
                self._git_dir_identity.st_ino,
            ):
                raise GitCollectorError(_GIT_DIR_CHANGED)
            yield fd
        finally:
            os.close(fd)

    def _refuse_alternates(self) -> None:
        """`objects/info/alternates` غير الفاضي = كائنات من مستودع تاني → رفض."""
        git_dir_fd = self._open_git_dir()

        try:
            objects = self._open_child(
                git_dir_fd, "objects", os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
            )
            if objects is None:
                return
            try:
                info = self._open_child(
                    objects, "info", os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
                )
                if info is None:
                    return
                try:
                    alternates = self._open_child(
                        info, "alternates", os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC
                    )
                    if alternates is None:
                        return
                    try:
                        content = os.read(alternates, 8192)
                    finally:
                        os.close(alternates)
                finally:
                    os.close(info)
            finally:
                os.close(objects)
        finally:
            os.close(git_dir_fd)

        if content.strip():
            raise GitCollectorError(_ALTERNATES_REFUSED)

    def _verify_identity(self) -> None:
        """
        بعد التشغيل: git نفسه بيقول إيه هو الـgit dir والـtoplevel؟ الاتنين
        لازم يكونوا جوّه الحدود، وإلا المستودع مش اللي إحنا فتحناه.
        """
        absolute_git_dir = self._git("rev-parse", "--absolute-git-dir").strip()
        if not absolute_git_dir or not _is_inside(absolute_git_dir, self._boundaries()):
            raise GitCollectorError(_GIT_DIR_OUTSIDE)

        bare = self._git("rev-parse", "--is-bare-repository").strip().lower() == "true"
        if not bare:
            toplevel = self._git("rev-parse", "--show-toplevel").strip()
            if not toplevel or not _is_inside(toplevel, self._boundaries()):
                raise GitCollectorError(_GIT_DIR_OUTSIDE)

    # ------------------------------------------------------------------
    # تشغيل git
    # ------------------------------------------------------------------
    def _git(self, *args: str, timeout_seconds: float | None = None) -> str:
        with self._pinned_git_dir() as git_fd:
            command = ["git"]
            env = dict(self._env)
            pass_fds: Tuple[int, ...] = ()

            if self._cwd_is_pinned:
                # لينكس: git بيشتغل على الـinode المثبت، مش على المسار.
                env["GIT_DIR"] = f"/proc/self/fd/{git_fd}"
                pass_fds = (git_fd,)
                if not self._bare:
                    env["GIT_WORK_TREE"] = f"/proc/self/fd/{self._dir.fd}"
                    pass_fds = (git_fd, self._dir.fd)
            else:
                # ماك: مفيش /proc — مسار + إعادة تحقق فورية قبل كل أمر.
                command += ["-C", self.repo_path]
                env["GIT_DIR"] = self._git_dir
                if not self._bare:
                    env["GIT_WORK_TREE"] = self.repo_path

            command += [
                "-c", "core.fsmonitor=false",
                "-c", "core.hooksPath=/dev/null",
                *args,
            ]
            effective_timeout = (
                GIT_TIMEOUT_SECONDS if timeout_seconds is None else float(timeout_seconds)
            )
            # Retry only for transient process-spawn failures, never for a
            # non-zero git exit (that is a permanent condition). Read-only
            # commands only, and the sleep stays inside the caller's budget.
            last_error = None
            for attempt in range(GIT_RETRY_ATTEMPTS):
                try:
                    return self._run_git_once(
                        command, env=env, pass_fds=pass_fds, timeout=effective_timeout
                    )
                except OSError as exc:
                    last_error = exc
                    if attempt + 1 >= GIT_RETRY_ATTEMPTS:
                        break
                    time.sleep(
                        GIT_RETRY_BASE_SECONDS + random.uniform(0, GIT_RETRY_JITTER_SECONDS)
                    )
            raise GitCollectorError(_GIT_FAILED) from last_error

    def _run_git_once(self, command, *, env, pass_fds, timeout: float) -> str:
        """
        Run git once in its own process group so termination reaches the
        process and its children. subprocess.run(timeout=...) kills only the
        direct child and leaves grandchildren behind.
        """
        process = subprocess.Popen(
            command,
            cwd=self._cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            pass_fds=pass_fds,
            start_new_session=True,
        )
        _register_process(process)
        try:
            try:
                stdout, _ = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                terminated = _terminate_process_group(process)
                if not terminated:
                    raise GitCollectorError(_GIT_TERMINATION_FAILED) from None
                raise GitCollectorError(_GIT_TIMEOUT) from None
            if process.returncode != 0:
                raise GitCollectorError(_GIT_FAILED)
            return stdout
        finally:
            _unregister_process(process)

    # ------------------------------------------------------------------
    # الواجهة القديمة (نفس السلوك، من غير مسارات في الرسائل)
    # ------------------------------------------------------------------
    def collect_diff(self, commit: str | None = None, deadline=None) -> str:
        """
        لو commit اتحدد: `git show <commit>`. لو مفيش: diff آخر commit
        (HEAD~1..HEAD). القيمة بتمر على validate_commit_ref قبل أي argv،
        و`--no-ext-diff --no-textconv` في المسارين عشان أي driver أو textconv
        متعرّف في إعدادات المستودع ما يتنفّذش.
        """
        if commit is None:
            diff = self._git(
                "diff", "--no-ext-diff", "--no-textconv", "HEAD~1", "HEAD",
                timeout_seconds=_remaining(deadline, "git"),
            )
        else:
            ref = validate_commit_ref(commit)
            diff = self._git(
                "show", "--format=", "--no-ext-diff", "--no-textconv", ref, "--",
                timeout_seconds=_remaining(deadline, "git"),
            )
        if not diff.strip():
            raise GitCollectorError(_EMPTY_DIFF)
        return diff

    def resolve_commit_sha(self, ref: str = "HEAD", deadline=None) -> str:
        """بيحوّل ref صالح لـ commit SHA كامل. بيرمي GitRefValidationError لو الـ ref نفسه غير صالح."""
        safe_ref = validate_commit_ref(ref)
        return self._git(
            "rev-parse", "--verify", safe_ref, timeout_seconds=_remaining(deadline, "git")
        ).strip()

    def resolve_branch(self, deadline=None) -> str:
        return self._git(
            "rev-parse", "--abbrev-ref", "HEAD", timeout_seconds=_remaining(deadline, "git")
        ).strip()


def _terminate_process_group(process, grace_seconds: float = _TERMINATION_GRACE_SECONDS) -> bool:
    """
    Terminate a git process group: SIGTERM, then SIGKILL after the grace
    period, then actually verify the group is gone. Returns True only when
    the group no longer exists, so callers never claim a cancellation the
    operating system did not perform.
    """
    try:
        pgid = os.getpgid(process.pid)
    except ProcessLookupError:
        return True
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    try:
        process.wait(timeout=grace_seconds)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            return True
        try:
            process.wait(timeout=grace_seconds)
        except subprocess.TimeoutExpired:
            pass
    # A killed child stays in the group as a zombie until whoever inherited it
    # reaps it. That is gone for our purposes, so the check looks for live
    # processes only, and gives the kernel a moment to finish the job.
    give_up_at = time.monotonic() + grace_seconds
    while True:
        if not _group_has_live_processes(pgid):
            return True
        if time.monotonic() >= give_up_at:
            return False
        time.sleep(0.02)


def _group_has_live_processes(pgid: int) -> bool:
    """
    True only when the process group still contains something that is not a
    zombie. Falls back to the signal probe where /proc is unavailable.
    """
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass

    proc = "/proc"
    if not os.path.isdir(proc):
        return True

    for entry in os.listdir(proc):
        if not entry.isdigit():
            continue
        try:
            with open(os.path.join(proc, entry, "stat"), "rb") as stat_file:
                raw = stat_file.read().decode("utf-8", "replace")
        except OSError:
            continue
        try:
            # fields after the command name: state ppid pgrp ...
            fields = raw[raw.rindex(")") + 2:].split()
            state = fields[0]
            process_group = int(fields[2])
        except (ValueError, IndexError):
            continue
        if process_group == pgid and state != "Z":
            return True
    return False


def _remaining(deadline, stage: str):
    """Remaining request budget as the git timeout, or None when no deadline."""
    if deadline is None:
        return None
    return deadline.timeout_for(stage, GIT_TIMEOUT_SECONDS)
