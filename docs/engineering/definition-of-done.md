# Zylar — Engineering Definition of Done

Applies separately to **documentation phases (Phase 8, formerly Phase 0)** and **implementation work packages (Phases 9–13, formerly Phases 1–5)**. *(Historical review IDs such as `P0-F*` and `P0-R*` remain unchanged.)*

---

## 1. Lifecycle States (Authored ≠ Verified ≠ Approved ≠ Closed) (`P0-R40`)

```text
OPEN -> IN_PROGRESS -> IMPLEMENTED -> VERIFIED -> APPROVED -> CLOSED
```

Additional states: `BLOCKED`, `DEFERRED`, `DUPLICATE`, `REOPENED`.

- **`IMPLEMENTED`:** Deliverable authored (docs) or code changed (impl). Does **not** imply checks passed.
- **`VERIFIED`:** Applicable technical acceptance checks executed and passed after the final edit, with evidence attached. **Verification tier must be stated explicitly:**
  - *Automated structural check* (link targets, column counts, ID uniqueness, path existence).
  - *Textual hazard-pattern scan* (absence of selected bad patterns — does **not** prove operational safety).
  - *Independent semantic review* (logic, concurrency predicates, destructive-command safety, contract consistency).
  - *Runtime verification* (executed tests, migrations, containers, drills on real target systems).
- **`APPROVED`:** Required human gate approval recorded. **Human approval never converts a `FAIL` verification into `PASS`.**
- **`CLOSED`:** All acceptance criteria, mandatory subordinate child criteria, verification evidence, and required approvals are complete.

**Authorized exclusions vs failures (`P0-R41`):** Explicitly approved exclusions (e.g., holding staged root `README.md` untouched during Phase 8), unavailable external artifacts formally disclosed (`ZYL-001`–`038`, `Pasted markdown (3/4/5).md`), and future-phase execution deferred by scope (running Phase 12 runbooks or Phase 9 tests) are **authorized exclusions / deferred dependencies**, not Phase 8 defects.

---

## 2. Canonical Phase 8 Exit Checklist — Documentation Baseline (12 Items)

- [ ] 1. Repository baseline evidence preserved (sanitized before/after branch, HEAD, staged index entries, changed-path & source fingerprints).
- [ ] 2. Authorized documentation scope respected (zero unauthorized code/config/README/Git mutations).
- [ ] 3. Existing staged, unstaged, and untracked user work preserved intact.
- [ ] 4. Original 38-finding allocations (`ZYL-001`–`038`) strictly separated from supplementary findings (`ZYL-SUP-*`).
- [ ] 5. Finding provenance, confidence, severity vs priority/blocking, and dirty-tree source fingerprints recorded.
- [ ] 6. Roadmap dependencies, closure ownership, and 10→14 gate mapping consistent.
- [ ] 7. Current and target architectures reconciled (post-commit LLM, lease fencing, artifact recovery, ML authority).
- [ ] 8. Threat model granular evidence stages and operational runbook safety verified (no unsafe defaults or unsupported guarantees).
- [ ] 9. Requirements traceability, invariants, provisional NFRs, and TBD metrics documented.
- [ ] 10. Verification tiers recorded separately (structural checks, hazard-pattern scans, semantic review, runtime verification = `NOT EXECUTED` in P8).
- [ ] 11. No unsupported verification, hazard-free, benchmark, zero-downtime, or production-readiness claims.
- [ ] 12. Independent corrective review completed and explicit human Phase 8 exit approval recorded.

---

## 3. Implementation Work-Package Checklist — Phases 9–13 (15 Items)

Every implementation work package must satisfy all applicable items before transitioning to `VERIFIED` / `CLOSED`:

- [ ] 1. Requirements and acceptance criteria established.
- [ ] 2. Root cause verified against live source (not docs/summaries alone).
- [ ] 3. Minimal suitable design selected (no speculative abstractions or excluded tech).
- [ ] 4. Backward compatibility preserved (or breaking change documented).
- [ ] 5. Security implications reviewed (auth, RBAC, secrets, untrusted input, least privilege).
- [ ] 6. Transaction and concurrency implications reviewed (atomicity, fencing, idempotency).
- [ ] 7. Relevant regression tests added alongside the fix (negative, boundary, failure paths).
- [ ] 8. Required tests executed successfully after the final edit (real PG / built images where required; exact skipped counts disclosed).
- [ ] 9. Linting and type checks passing across maintained scope.
- [ ] 10. Failure handling, sanitization, and observability verified.
- [ ] 11. Migration, backup prerequisite, and rollback implications documented (and tested for schema changes).
- [ ] 12. Affected documentation updated (architecture, runbooks, threat model, requirements).
- [ ] 13. Findings register (incl. child criteria) and progress tracker updated with exact evidence.
- [ ] 14. Changes reviewed without unrelated/out-of-scope edits.
- [ ] 15. Verification evidence attached (commit SHA, command, exit code, test/drill artifacts).

*Mock-only tests never close PostgreSQL, container, concurrency, or recovery invariants. Completing documentation (`P8.*`) never closes any `ZYL-SUP-*` application defect.*

---

## 4. Gate & Review Governance

- **Gate 1 (Pre-Implementation):** High-risk changes (auth, secrets, RBAC, DB roles, migrations, Compose/deployment, destructive ops) require plan + `security-review` and/or `database-review` + explicit human approval *before* implementation edits.
- **Gate 2 (Release / Consequential Operations):** Passing tests never implies authorization to deploy, run production migrations, rotate production secrets, or perform destructive drills. Phase 12 (operational qualification) and Phase 13 (integrated release qualification) require `production-readiness` review mapped to all 14 canonical release gates plus explicit human sign-off.
- **CodeRabbit (Supplementary Review):** If unavailable, record `NOT PERFORMED` / pending (non-blocking for Phase 8). When available in Phases 9–13, run read-only after canonical review, reconcile duplicates, assign new `ZYL-SUP-*` IDs for distinct confirmed findings, document false-positive rationale, and block release gates on unresolved confirmed Critical findings.
