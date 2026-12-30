# Releasing AutoRCA

The distribution version lives in version.py only. The CLI
--version output, the web Server header and pyproject.toml
(setuptools dynamic version) derive from it, and
tests/test_version.py fails if they drift. Rules-config
(rules-config-v9), the JSON report schema and the corpus schema
are versioned separately; a distribution release does not change
them, and changing them does not by itself bump this version.

## Versioning

Semantic Versioning, pre-1.0: minor for new diagnosis coverage,
sources or report fields; patch for fixes with no behavior change
beyond the fix. A wrong-diagnosis fix is always at least a patch
release with a changelog entry saying so plainly.

## Release checklist

1. Bump __version__ in version.py and add the dated
   CHANGELOG.md section in the same commit. Nothing else carries
   the number; do not edit copies elsewhere, there are none.
2. Full test suite green and evaluation gate with no diff, unless
   the release intentionally transitions the baseline (separate
   commit, archived baseline, recorded hashes, as before).
3. Language and hard labs: 14/14 and 8/8, zero WRONG, or the misses
   inspected and recorded as collection timing, not attributed.
4. Merge to main and push; wait for green CI on main.
5. The owner creates and pushes the annotated tag. Tagging is an
   outward-facing step and needs its own explicit approval, like
   push and merge:

       git tag -a vX.Y.Z -m "AutoRCA X.Y.Z"
       git push origin vX.Y.Z

6. Create the GitHub release from the changelog section for that
   version. Do not claim image publication, runner trials or
   independent-test results that have not happened.
7. Verify from a clean checkout of the tag:

       python autorca.py --version

   It must print autorca X.Y.Z matching the tag.

## What a release is not

- Not a PyPI publication: pyproject.toml is metadata, not yet an
  installable distribution.
- Not a Docker image publication until the registry workflow lands;
  the image contract (saved evidence only, no kubectl) is unchanged
  by a version bump.
- Not a rules or baseline change: those keep their own versioning
  and approval gates.
