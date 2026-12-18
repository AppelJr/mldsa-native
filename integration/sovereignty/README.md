# Sovereignty task-aware ML-DSA integration

This layer consumes the multi-level APIs already provided by mldsa-native; it does not modify the cryptographic implementation.

## Parameter-set selection

The selector chooses ML-DSA-87, then ML-DSA-65, then ML-DSA-44. Selection is task-bound and fail-closed:
- A resolved task ID, policy version, and authorization reference are mandatory.
- Every permitted parameter set is explicit. Lower sets are never an implicit fallback.
- The minimum parameter set prevents a downgrade below the task's required security level.
- Available sets must reflect the actual compiled integration capability, not a requested value or executable label.
- If no permitted implementation is available, selection fails with NO_IMPLEMENTATION.
- The result records whether a stronger permitted implementation was unavailable.

The selector does not authenticate policy documents. The caller must verify policy provenance and authorization before constructing the policy structure. Identity (creator), authorization (permission), and provenance (source/process) remain separate. Unknown task IDs must be denied by the policy resolver.

The native repository already includes multi-level builds exposing mldsa44_*, mldsa65_*, and mldsa87_* APIs. See examples/monolithic_build_multilevel. A single-level build defaults to parameter set 44 unless MLD_CONFIG_PARAMETER_SET is explicitly configured. A binary label is not proof of the selected set.

## Complete artifact inventory

manifest.py creates and verifies a deterministic JSON inventory using the real external b3sum executable. BLAKE3 is mandatory; no hash fallback exists. The manifest must be stored outside the artifact root.

    python3 integration/sovereignty/manifest.py create ./release-artifacts ./release-manifest.json
    python3 integration/sovereignty/manifest.py verify ./release-artifacts ./release-manifest.json

Verification compares the exact directory path set, rejects symlinks and non-regular files, checks sizes, and recomputes each BLAKE3 digest. It does not rely on b3sum --check to establish directory completeness.

The manifest is an integrity inventory, not an authorization or signature. A release envelope must separately bind canonical manifest bytes to the authorized ML-DSA signature and independently pinned signer identity. No private key, token, or secret belongs in this repository.

## Build and tests

    cc -std=c90 -Wall -Wextra -Werror -pedantic integration/sovereignty/task_policy.c integration/sovereignty/test_task_policy.c -o /tmp/test_task_policy
    /tmp/test_task_policy
    python3 -m unittest discover -s integration/sovereignty -p 'test_*.py' -v

Python unit tests isolate inventory logic with a test digest provider. CI additionally checks the real b3sum executable against the BLAKE3 empty-input known-answer digest. These tests do not claim an ML-DSA signature or release was produced.
