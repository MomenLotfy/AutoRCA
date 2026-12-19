"""
tests/test_access_devices.py
-----------------------------------------------------------------------------
فحص الجهاز (st_dev) في طبقة الوصول: ملف عادي جوّه الجذر نصًّا لكن على
نظام ملفات تاني بيترفض.

الاختبار حقيقي مش محاكاة: `/dev` (devtmpfs) و`/dev/shm` (tmpfs) عادًة
جهازين مختلفين، و`/dev/shm/<file>` مساره جوّه `/dev` نصًّا ومن غير أي
symlink. لو البيئة مش كده، الاختبار بيتخطى بسبب واضح.
-----------------------------------------------------------------------------
"""

from __future__ import annotations

import os

import pytest

from access import AccessDenied, AccessPolicy


def test_file_on_a_different_device_is_refused(tmp_path):
    root = "/dev"
    other = "/dev/shm"
    if not (os.path.isdir(root) and os.path.isdir(other)):
        pytest.skip("/dev or /dev/shm is not available on this platform")
    if os.path.islink(other):
        pytest.skip("/dev/shm is a symlink here; the device check could not be isolated")

    root_dev = os.stat(root).st_dev
    other_dev = os.stat(other).st_dev
    if root_dev == other_dev:
        pytest.skip("/dev and /dev/shm are on the same device here")

    target = os.path.join(other, f"autorca-device-check-{os.getpid()}.txt")
    with open(target, "w", encoding="utf-8") as handle:
        handle.write("x\n")
    try:
        assert os.stat(target).st_dev != root_dev
        with AccessPolicy.from_roots([root], max_bytes=1024) as policy:
            with pytest.raises(AccessDenied):
                policy.open_text(target)
    finally:
        os.unlink(target)
