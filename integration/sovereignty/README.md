# Sovereignty task-aware ML-DSA integration

This layer consumes the multi-level APIs already provided by mldsa-native. It does not modify the cryptographic implementation.

## Parameter-set selection and signed task policy

The dispatcher prefers ML-DSA-87, then ML-DSA-65, then ML-DSA-44. Selection is task-bound and fail-closed.

- Every task policy is a separate canonical JSON document and must carry an ML-DSA-87 signature using context SOV-POLICY/1.
- The verifier public key is supplied from the independently pinned owner trust store; it is not loaded from the policy document or repository.
- The signed policy identifies task_id, policy_version, creator_identity, authorization_ref, and provenance_ref as separate fields.
- The policy explicitly declares minimum_parameter_set and permitted_parameter_sets. A lower set is never an implicit fallback.
- The dispatcher probes each compiled tool with --info and checks its reported FIPS 204 parameter set before selection.
- A missing higher implementation can fall back only to a lower implementation explicitly permitted by that task policy and never below its minimum.
- A selected tool failure does not trigger a second attempt with a weaker parameter set.
- Unknown task IDs, invalid signatures, non-canonical policies, duplicate JSON keys, malformed policy fields, or unavailable permitted implementations are refused.

The dispatcher writes a selection receipt to stderr containing task ID, selected parameter set, fallback flag, policy version, authorization reference, creator identity, provenance reference, and the real BLAKE3 digest of the signed policy bytes. A caller may bind that receipt into its append-only audit system.

Example invocation after the owner has created and pinned a policy public key:

    python3 integration/sovereignty/dispatch.py --task-id release/signing --policy task-policy.json --policy-signature task-policy.sig --policy-public-key /secure/pinned/policy.pk --tools-dir /secure/mldsa-tools keygen /secure/keys/task.pk /secure/keys/task.sk

The policy signature is always verified with ML-DSA-87. The selected operation uses the parameter-set-specific tool. Keys are parameter-set-specific; use the dispatcher's keygen operation for the selected task before signing. The policy public key must be independently pinned outside the repository.

The C selector in task_policy.c provides the same ordered fail-closed selection primitive for native callers. Its caller must authenticate the policy before constructing the structure and must keep creator identity, authorization, and provenance separate.

## Native tool build

Builds three distinct executables from the same local mldsa-native checkout. Each build explicitly sets and compile-time checks MLD_CONFIG_PARAMETER_SET.

    tools/mldsa/build.sh . /secure/mldsa-tools
    /secure/mldsa-tools/mldsa87_tool --info
    /secure/mldsa-tools/mldsa65_tool --info
    /secure/mldsa-tools/mldsa44_tool --info

The CLI wrapper uses OS entropy, exact-size key reads, restrictive secret-key permissions, no-overwrite key creation, bounded message input, EINTR-safe I/O, and a fixed FIPS 204 context limit. It does not implement cryptographic operations itself; all ML-DSA operations are delegated to mldsa-native. The --info output is capability identification, not independent binary attestation.

## Complete artifact inventory

manifest.py creates and verifies a deterministic JSON inventory using the real external b3sum executable. BLAKE3 is mandatory; no hash fallback exists. The manifest must be stored outside the artifact root.

    python3 integration/sovereignty/manifest.py create ./release-artifacts ./release-manifest.json
    python3 integration/sovereignty/manifest.py verify ./release-artifacts ./release-manifest.json

Verification compares the exact directory path set, rejects symlinks and non-regular files, checks sizes, and recomputes each BLAKE3 digest. It does not rely on b3sum --check to establish directory completeness.

The manifest is an integrity inventory, not an authorization or signature. A release envelope must separately bind canonical manifest bytes to the authorized ML-DSA signature and independently pinned signer identity. No private key, token, or secret belongs in this repository.

## Build and tests

    cc -std=c90 -Wall -Wextra -Werror -pedantic integration/sovereignty/task_policy.c integration/sovereignty/test_task_policy.c -o /tmp/test_task_policy
    /tmp/test_task_policy
    tools/mldsa/build.sh . /tmp/mldsa-tools
    python3 tools/mldsa/test_roundtrip.py /tmp/mldsa-tools
    python3 -m unittest discover -s integration/sovereignty -p 'test_*.py' -v

CI exercises all three real parameter-set keygen/sign/verify paths, modified-message rejection, no-overwrite behavior, policy parsing/selection, complete inventory checks, and the BLAKE3 empty-input known-answer digest. A successful build/test run does not by itself claim that a production key, authorized policy, SCAR receipt, or release has been created.
