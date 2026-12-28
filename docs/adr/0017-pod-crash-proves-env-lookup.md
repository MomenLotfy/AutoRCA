# 0017: A pod crash can prove a missing environment variable

Amends ADR 0014 (a `<frozen os>` frame alone is not proof). That stays true for a log on its own.

Accepted only when all of these hold:
1. The pod reports exactly one abnormal termination: exit 1, reason Error.
2. The `KeyError` is the last line of that container's log (it was not handled).
3. The frame before it is `<frozen os>` `__getitem__`, or ADR 0014 already proved `os.environ`.

Limits: the pod file and the log must come from the same pod (the collector guarantees it).
A `KeyError` from an ordinary dict still abstains.
