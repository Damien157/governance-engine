"""Mutation cases for scripts/mutation_check.py.

Each case undoes one fix (patches: exact (old, new) pairs, each anchor must
occur exactly once) and names the tests that must go RED. Cases come from the
error-digest PRs: #51 (keyed digest on every path), #52 (hardening), #53
(class allowlist), the sqlite3 allowlist follow-up, and the Rekor rollback-check
hardening that followed #56 (Damien's review t210u). When a fix's code moves,
update its anchor here; a stale anchor fails loudly, it is never skipped.
"""
from __future__ import annotations

from typing import Any, Dict, List

ED = "src/governed_stack/error_digest.py"
STACK = "src/governed_stack/stack.py"
ENGINE = "certified_governance_unified.py"
RELAY = "src/governed_stack/mail_relay_providers.py"
T = "tests/test_error_digest.py::"
FINAL = "tests/test_audit_final_decision.py::TestAuditFinalDecision::"
MAIL = "tests/test_mail_relay.py::TestCraftedErrorText::"
CG = "src/governed_stack/credential_guard.py"
TCG = "tests/test_credential_guard.py::"
MR = "src/governed_stack/mail_relay.py"
SM = "src/governed_stack/sealed_mail.py"
COMPOSE = "deploy/no-creds/docker-compose.yml"
RB = "tests/test_mail_relay_boundary.py::"
CB = "tests/test_credential_boundary.py::"
AA = "src/governed_stack/audit_anchor.py"
RA = "src/governed_stack/rekor_anchor.py"
R = "tests/test_audit_anchor_rekor.py::"
JUDGE = "src/governed_stack/bio_semantic_judge.py"
MAILBIO = "src/governed_stack/mail_bio.py"
PLAINMAIL = "src/governed_stack/mail.py"
BIOPOL = "src/governed_stack/bio_policy.py"
CMB = "tests/test_mail_bio_combined.py::"
TDM = "tests/test_stack_3dm_tighten_only.py::TestStack3dmTightenOnly::"
DN = "src/governed_stack/decision_norm.py"
DNT = "tests/test_bio_decision_norm.py::"
RP = "tests/test_sealed_mail_recipient_policy.py::"
AWL = "tests/test_audit_single_writer_lock.py::"

CASES: List[Dict[str, Any]] = [
    # ---- #51: no raw exception text on any converted path ----------------
    dict(id="51-final-write-error", title="stack._error_digest stores str(exc)", file=STACK,
         patches=(("        return _keyed_error_digest(exc)\n",
                   "        return {**_keyed_error_digest(exc), 'error_message': str(exc)}  # MUTATION\n"),),
         tests=(FINAL + "test_crafted_exception_message_never_stored_or_returned",)),
    dict(id="51-trace-row", title="trace-row facts carry str(exc)", file=STACK,
         patches=(("            **self._error_digest(exc),\n        }",
                   "            **self._error_digest(exc),\n            'error_text': str(exc),  # MUTATION\n        }"),),
         tests=(FINAL + "test_crafted_exception_message_never_stored_or_returned",)),
    dict(id="51-qp-note", title="qp solver note carries str(exc)", file=STACK,
         patches=(('notes.append(f"qp_solver_error:{_digest_tag(qp_err)}")',
                   'notes.append(f"qp_solver_error:{_digest_tag(qp_err)}:{exc}")  # MUTATION'),),
         tests=(T + "TestPaths::test_qp_solver_error_notes",)),
    dict(id="51-3dm-note", title="3dm solver error stores str(exc)", file=STACK,
         patches=(('solver = {"kind": "3dm", "error": dm_err}',
                   'solver = {"kind": "3dm", "error": {**dm_err, "msg": str(exc)}}  # MUTATION'),),
         tests=(T + "TestPaths::test_3dm_solver_error_notes",)),
    dict(id="51-govern-error-log", title="govern_error log carries str(exc)", file=STACK,
         patches=(("                error=_keyed_error_digest(exc),\n",
                   "                error=str(exc),  # MUTATION\n"),),
         tests=(T + "TestPaths::test_govern_error_log",)),
    dict(id="51-engine-first-write", title="engine first-write log carries str(e)", file=ENGINE,
         patches=(("                        _digest_tag(error_digest(e)),\n                    )",
                   "                        str(e),  # MUTATION\n                    )"),),
         tests=(T + "TestPaths::test_engine_first_write_failure",)),
    dict(id="51-engine-ops-error", title="engine result error=str(e)", file=ENGINE,
         patches=(('                "error": digest["error_class"],\n',
                   '                "error": str(e),  # MUTATION\n'),),
         tests=(T + "TestPaths::test_engine_top_level_error_is_class_only_ops_error",)),
    dict(id="51-chain-log", title="chain-verification log carries str(e)", file=ENGINE,
         patches=(('logger.error("Chain verification unavailable: %s", _digest_tag(error_digest(e)))',
                   'logger.error("Chain verification unavailable: %s", e)  # MUTATION'),),
         tests=(T + "TestPaths::test_chain_verification_unavailable",)),
    dict(id="51-anchor-log", title="anchor-update log carries str(e)", file=ENGINE,
         patches=(('logger.warning("audit anchor update failed: %s", _digest_tag(error_digest(e)))',
                   'logger.warning("audit anchor update failed: %s", e)  # MUTATION'),),
         tests=(T + "TestPaths::test_anchor_update_failure",)),
    dict(id="51-relay-digest", title="relay error_digest stores str(exc)", file=RELAY,
         patches=(("error_digest = _shared_error_digest\n",
                   "def error_digest(exc, detail=None):  # MUTATION\n"
                   "    return {**_shared_error_digest(exc, detail), 'msg': str(exc)}\n"),),
         tests=(MAIL + "test_crafted_exception_message_never_stored",)),
    dict(id="51-provider-detail", title="ProviderError.digest keeps detail", file=RELAY,
         patches=(('        self.digest: Dict[str, Any] = digest_text(f"ProviderError.{kind}", detail or "")',
                   '        self.digest: Dict[str, Any] = {**digest_text(f"ProviderError.{kind}", detail or ""),'
                   ' "detail": detail}  # MUTATION'),),
         tests=(MAIL + "test_crafted_provider_response_never_stored",)),
    dict(id="51-unkeyed-fallback", title="no key falls back to unkeyed sha256", file=ED,
         patches=(('            out["error_hmac"] = None\n',
                   '            out["error_hmac"] = hashlib.sha256(text.encode()).hexdigest()  # MUTATION\n'),),
         tests=(FINAL + "test_crafted_message_no_key_stores_no_hash",
                T + "TestHelper::test_no_key_stores_no_hash_at_all")),
    # ---- #52: hardening ---------------------------------------------------
    dict(id="52-key-str-to-bytes", title="hex str key no longer decoded to bytes", file=ED,
         patches=(("""        text = raw.strip()
        if not text or len(text) % 2 or not _HEX_RE.match(text):
            return None
        try:
            key = binascii.unhexlify(text)
        except (binascii.Error, ValueError):
            return None""", """        key = raw  # MUTATION: no conversion"""),),
         tests=(T + "TestHardening::test_str_and_bytes_keys_both_produce_an_hmac",)),
    dict(id="52-visible-fallback", title="internal failure disguised as '<unnamed>'/'<32'", file=ED,
         patches=(("""    except Exception:
        return dict(FAILED_DIGEST)


def error_digest""", """    except Exception:
        return {"error_class": "<unnamed>", "error_size_bucket": "<32"}  # MUTATION


def error_digest"""),),
         tests=(T + "TestHardening::test_internal_failure_is_visible_not_disguised",)),
    dict(id="52-no-key-reason", title="missing key: null hash + reason omitted", file=ED,
         patches=(("""        else:
            out["error_hmac"] = None
            out["error_hmac_reason"] = reason or REASON_BAD_KEY""", """        # MUTATION: no null/reason"""),),
         tests=(T + "TestHardening::test_missing_key_writes_null_with_reason",)),
    dict(id="52-required-mode", title="required-mode start-up check is a no-op", file=ED,
         patches=(("    if not required:\n        return\n    key, reason",
                   "    if True:  # MUTATION\n        return\n    key, reason"),),
         tests=(T + "TestHardening::test_required_mode_fails_at_startup",
                T + "TestHardening::test_required_mode_blocks_stack_and_relay_startup")),
    dict(id="52-safe-class-replace", title="safe_class replaces bad chars instead of rejecting", file=ED,
         patches=(("""    if isinstance(error_class, str) and _CLASS_RE.fullmatch(error_class) and _allowed_name(error_class):
        return error_class
    return "<invalid>\"""", """    if not isinstance(error_class, str):  # MUTATION
        return "<invalid>"
    cleaned = re.sub(r"[^A-Za-z0-9_.]", "_", error_class)[:CLASS_MAX]
    return cleaned or "<invalid>\""""),),
         tests=(T + "TestHardening::test_safe_class_caps_length_and_characters",)),
    dict(id="52-key-id-raw-hash", title="key_id is a raw hash of the key", file=ED,
         patches=(("    return hmac.new(key, KEY_ID_LABEL, hashlib.sha256).hexdigest()[:8]",
                   "    return hashlib.sha256(key).hexdigest()[:8]  # MUTATION"),),
         tests=(T + "TestHardening::test_key_id_stable_and_changes_on_rotation",)),
    dict(id="52-key-id-constant", title="key_id constant (rotation invisible)", file=ED,
         patches=(("    return hmac.new(key, KEY_ID_LABEL, hashlib.sha256).hexdigest()[:8]",
                   '    return "00000000"  # MUTATION'),),
         tests=(T + "TestHardening::test_key_id_stable_and_changes_on_rotation",)),
    # ---- #53: class allowlist ---------------------------------------------
    dict(id="53-fullmatch", title="fullmatch reverted to re.match with ^...$", file=ED,
         patches=(('_CLASS_RE = re.compile(r"[A-Za-z0-9_.]{1,%d}" % CLASS_MAX)',
                   '_CLASS_RE = re.compile(r"^[A-Za-z0-9_.]{1,%d}$" % CLASS_MAX)'),
                  ('    if isinstance(error_class, str) and _CLASS_RE.fullmatch(error_class) and _allowed_name(error_class):',
                   '    if isinstance(error_class, str) and _CLASS_RE.match(error_class)'
                   ' and _allowed_name(error_class.rstrip("\\n")):')),
         tests=(T + "TestClassAllowlist::test_fullmatch_rejects_trailing_newline_and_cr",)),
    dict(id="53-allowlist", title="allowlist removed (any clean name passes)", file=ED,
         patches=(('    if isinstance(error_class, str) and _CLASS_RE.fullmatch(error_class) and _allowed_name(error_class):',
                   '    if isinstance(error_class, str) and _CLASS_RE.fullmatch(error_class):  # MUTATION'),
                  ("            cls: Any = class_label(type(exc))",
                   "            cls: Any = type(exc).__name__  # MUTATION")),
         tests=(T + "TestClassAllowlist::test_secret_shaped_runtime_class_is_invalid",
                T + "TestPaths::test_runtime_class_name_never_stored_or_logged")),
    dict(id="53-identity", title="class decided by name only (no identity check)", file=ED,
         patches=(("        if cls in BUILTIN_EXCEPTIONS and getattr(builtins, name, None) is cls:",
                   "        if name in BUILTIN_EXCEPTION_NAMES:  # MUTATION"),
                  ("            if m is not None and vars(m).get(name) is cls:",
                   "            if True:  # MUTATION")),
         tests=(T + "TestClassAllowlist::test_runtime_valueerror_never_passes_as_the_real_one",)),
    dict(id="53-cap-40", title="length cap back to 64", file=ED,
         patches=(("CLASS_MAX = 40\n", "CLASS_MAX = 64\n"),),
         tests=(T + "TestClassAllowlist::test_length_cap_40",)),
    # Same size, same second as the original: the stale-.pyc trap.
    dict(id="53-min-key-bytes", title="MIN_KEY_BYTES lowered to 16", file=ED,
         patches=(("MIN_KEY_BYTES = 32\n", "MIN_KEY_BYTES = 16\n"),),
         tests=(T + "TestClassAllowlist::test_min_key_bytes_pinned",)),
    # ---- sqlite3 allowlist (follow-up to #53) -----------------------------
    dict(id="sqlite-identity", title="sqlite3 classes no longer allowed by identity", file=ED,
         patches=(("""        for known, label in STDLIB_EXCEPTIONS.items():
            if cls is known:
                return label
""", ""),),
         tests=(T + "TestSqliteAllowlist::test_real_sqlite_classes_are_labelled",
                T + "TestPaths::test_real_sqlite_integrity_error_on_final_write_is_labelled",
                T + "TestPaths::test_real_sqlite_operational_error_on_final_write_is_logged")),
    dict(id="sqlite-by-name", title="sqlite3 allowed by name/module instead of identity", file=ED,
         patches=(("            if cls is known:\n",
                   "            if getattr(cls, '__name__', '') == known.__name__:  # MUTATION\n"),),
         tests=(T + "TestSqliteAllowlist::test_fakes_and_other_sqlite_classes_stay_invalid",)),
    dict(id="sqlite-safe-class", title="sqlite3 names dropped from safe_class", file=ED,
         patches=((" or name in STDLIB_EXCEPTION_NAMES:\n", ":  # MUTATION\n"),),
         tests=(T + "TestSqliteAllowlist::test_real_sqlite_classes_are_labelled",)),
    # ---- #45: no raw agent credentials (role cache, forbidden names) -------
    dict(id="45-role-live-mapping", title="explicit environ reads the live role (cache skipped)", file=CG,
         patches=(("    if environ is None:\n        return _STARTUP_ROLE\n    explicit = _read_role(environ)\n",
                   "    if environ is None:\n        return _STARTUP_ROLE\n    return _read_role(environ)  # MUTATION\n"
                   "    explicit = _read_role(environ)\n"),),
         tests=(TCG + "test_explicit_environ_can_only_make_role_stricter",
                TCG + "test_explicit_environ_does_not_change_cache")),
    dict(id="45-role-loosen", title="sidecar in a mapping beats an agent startup role", file=CG,
         patches=(("    if ROLE_AGENT in (_STARTUP_ROLE, explicit):\n",
                   "    if ROLE_AGENT == explicit:  # MUTATION\n"),),
         tests=(TCG + "test_explicit_environ_can_only_make_role_stricter",)),
    dict(id="45-anchor-names", title="anchor key env names dropped from the forbidden list", file=CG,
         patches=(("    {ERROR_DIGEST_KEY_ENV, ERROR_DIGEST_KEY_FILE_ENV, ANCHOR_SIGNING_KEY_ENV, ANCHOR_SIGNING_KEY_FILE_ENV}\n",
                   "    {ERROR_DIGEST_KEY_ENV, ERROR_DIGEST_KEY_FILE_ENV}  # MUTATION\n"),),
         tests=(TCG + "test_forbidden_names_are_the_digest_and_anchor_key_vars",)),
    dict(id="45-anchor-secret-file", title="anchor key secret-dir entry not flagged", file=CG,
         patches=(('    "governance_anchor_signing_key",\n)', ")  # MUTATION"),),
         tests=(TCG + "test_digest_key_secret_file_trips_path_only",)),
    dict(id="45-anchor-file-var", title="file named by the anchor *_FILE var not flagged", file=CG,
         patches=(("AGENT_FORBIDDEN_FILE_VARS: tuple[str, ...] = (ERROR_DIGEST_KEY_FILE_ENV, ANCHOR_SIGNING_KEY_FILE_ENV)",
                   "AGENT_FORBIDDEN_FILE_VARS: tuple[str, ...] = (ERROR_DIGEST_KEY_FILE_ENV,)  # MUTATION"),),
         tests=(TCG + "test_every_key_file_var_target_trips_path_only",)),
    # ---- feat/agent-boundary: spool binding, one-use ALLOW, compose ------
    dict(id="boundary-seal-check", title="relay skips the signed draft-seal check", file=MR,
         patches=(("        seals = _draft_seal_hashes(storage, entry_id)\n        if not seals:\n",
                   "        seals = [claimed]  # MUTATION\n        if not seals:\n"),),
         tests=(RB + "TestReplay::test_different_recipients_under_valid_allow_refused",
                RB + "TestReplay::test_forged_spool_pointing_at_unsealed_allow_row_refused")),
    dict(id="boundary-claim-always", title="ALLOW claim always granted (replay)", file=MR,
         patches=(("        if cur.rowcount == 1:\n            return None\n",
                   "        return None  # MUTATION\n"),),
         tests=(RB + "TestReplay::test_same_allow_sent_twice_second_refused",
                RB + "TestReplay::test_claim_is_atomic_across_relay_instances",
                RB + "TestReplay::test_allow_consumed_then_other_content_refused_by_claim")),
    dict(id="boundary-claim-reopen", title="consumed claim reopened for any content", file=MR,
         patches=(("                \"WHERE mail_relay_allow_claims.content_sha256 = excluded.content_sha256 \"\n"
                   "                \"AND mail_relay_allow_claims.status = ?\",\n",
                   "                \"WHERE 1 = 1 OR ? IS NULL\",  # MUTATION\n"),),
         tests=(RB + "TestReplay::test_same_allow_sent_twice_second_refused",
                RB + "TestReplay::test_allow_consumed_then_other_content_refused_by_claim")),
    dict(id="boundary-seal-optional", title="adapter spools when the seal write fails", file=SM,
         patches=(("        except Exception:\n            return self._denied(STAGE_DRAFT_SEAL, \"BLOCK\", [REASON_DRAFT_SEAL_FAILED],\n"
                   "                                error_code=\"GOV_AUDIT_UNAVAILABLE\", entry_id=payload.entry_id)\n",
                   "        except Exception:  # MUTATION\n            seal_id = None\n"),),
         tests=(RB + "TestSealRequired::test_no_spool_when_seal_write_fails",)),
    dict(id="boundary-agent-spool", title="agent mounts the draft spool", file=COMPOSE,
         patches=(("    volumes:\n      - gov-socket:/run/governance\n\nnetworks:",
                   "    volumes:\n      - gov-socket:/run/governance\n      - mail-outbox:/outbox\n\nnetworks:"),),
         tests=(CB + "test_compose_agent_has_no_secrets_and_no_provider_route",)),
    dict(id="boundary-anchor-key-in-agent", title="anchor key also mounted into the agent", file=COMPOSE,
         patches=(("    group_add: [\"10010\"]\n",
                   "    group_add: [\"10010\"]\n    secrets: [governance_anchor_signing_key]\n"),),
         tests=(CB + "test_compose_agent_has_no_secrets_and_no_provider_route",
                CB + "test_compose_each_secret_mounted_only_into_its_owner")),
    # ---- Rekor rollback-check hardening (follow-up to #56) ----------------
    dict(id="rb-parse-bool", title="logIndex parse accepts bool (int(True)==1)", file=RA,
         patches=(("    if isinstance(value, bool):\n        return None\n", ""),),
         tests=(R + "test_parse_log_index_rejects_bool",
                R + "test_bool_index_that_still_verifies_is_rejected")),
    dict(id="rb-parse-negative", title="logIndex parse accepts negatives", file=RA,
         patches=(("    if value < 0:\n        return None\n", ""),),
         tests=(R + "test_parse_log_index_rejects_negative",)),
    dict(id="rb-ref-unparseable", title="reference index back to raw int(ref['logIndex'])", file=AA,
         patches=(("    ref_index = global_log_index(ref)\n    if ref_index is None:\n",
                   "    ref_index = int(ref[\"logIndex\"])  # MUTATION\n    if ref_index is None:\n"),),
         tests=(R + "test_reference_index_unparseable_fails_closed",)),
    dict(id="rb-receipt-strict", title="receipt_from_response back to int()", file=RA,
         patches=(('"logIndex": _strict_index(e["logIndex"]),  # global',
                   '"logIndex": int(e["logIndex"]),  # MUTATION'),),
         tests=(R + "test_receipt_from_response_rejects_bool_or_negative_index",)),
    dict(id="rb-not-fresh", title="handed-over/local reference accepted as fresh", file=AA,
         patches=(("            reasons.append(\"rollback:reference_not_fresh\")\n", ""),),
         tests=(R + "test_handed_over_reference_is_not_fresh",
                R + "test_reference_file_rolled_back_with_the_log")),
    dict(id="rb-fetch-failure", title="fresh fetch failure falls back to no check", file=AA,
         patches=(("            reasons.append(f\"rollback:reference_unavailable:{type(e).__name__}\")\n", ""),),
         tests=(R + "test_fresh_reference_fetch_failure_fails_closed",)),
    dict(id="rb-source-type", title="any object with latest_receipt_for_key is a fresh source", file=AA,
         patches=(("        if not isinstance(rc.reference_source, RekorClient):\n",
                   "        if False:  # MUTATION\n"),),
         tests=(R + "test_reference_source_must_be_a_rekor_client",)),
    dict(id="rb-empty-on-rekor", title="Rekor showing no entries passes", file=AA,
         patches=(("                reasons.append(\"rollback:reference_empty_on_rekor\")\n",
                   "                pass  # MUTATION\n"),),
         tests=(R + "test_rekor_shows_no_entries_but_receipts_exist",)),
    dict(id="rb-behind-local", title="reference older than a local receipt passes", file=AA,
         patches=(('        reasons.append(f"rollback:reference_behind_local:{ref_index}<{last_index}")\n',
                   "        pass  # MUTATION\n"),),
         tests=(R + "test_reference_behind_local_receipts_fails",)),
    dict(id="rb-local-shard-index", title="local side uses the shard-local proof index", file=AA,
         patches=(("        idx = global_log_index(receipt)\n",
                   "        idx = global_log_index(receipt.get(\"inclusionProof\"))  # MUTATION\n"),),
         tests=(R + "test_global_index_used_after_shard_rotation",)),
    dict(id="rb-ref-shard-index", title="reference side uses the shard-local proof index", file=AA,
         patches=(("    ref_index = global_log_index(ref)\n",
                   "    ref_index = global_log_index(ref.get(\"inclusionProof\"))  # MUTATION\n"),),
         tests=(R + "test_global_index_used_after_shard_rotation",
                R + "test_rollback_across_shard_rotation_detected")),
    dict(id="rb-fork-same-index", title="same index, different head not flagged", file=AA,
         patches=(("    if ref_index == last_index and ref_head != last_head:\n",
                   "    if False:  # MUTATION\n"),),
         tests=(R + "test_fork_same_index_detected",)),
    # ---- bio pipeline (#55: combines #48 + #49) -----------------------------
    dict(id="bio-strictest-wins", title="normalised stages skipped unless raw is ALLOW (#48 bug)",
         file=JUDGE,
         patches=(("    for stage, req in stages[1:]:\n",
                   "    for stage, req in (stages[1:] if best.policy.decision == 'ALLOW_CANDIDATE' else []):  # MUTATION\n"),),
         tests=(CMB + "TestStrictestStageWins::test_judge_raw_review_normalised_block_is_block",
                CMB + "TestStrictestStageWins::test_every_stage_runs_even_when_raw_is_review")),
    dict(id="bio-mail-shared-check", title="mail judges raw text with a private judge, not the pipeline",
         file=MAILBIO,
         patches=(("        judgement: BioJudgement = judge_bio_request(\n",
                   "        from .bio_semantic_judge import _judge_one  # MUTATION\n"
                   "        judgement: BioJudgement = (lambda r, j: _judge_one(r, j, 'raw'))(\n"),),
         tests=(CMB + "TestOneSharedCheck::test_every_path_calls_judge_bio_request_once",)),
    dict(id="bio-governedbio-shared-check", title="GovernedBio bypasses the stage pipeline",
         file=JUDGE,
         patches=(("    judgement = await asyncio.to_thread(judge_bio_request, request, judge)\n",
                   "    judgement = await asyncio.to_thread(_judge_one, request, judge, 'raw')  # MUTATION\n"),),
         tests=(CMB + "TestStrictestStageWins::test_mail_and_governed_bio_both_block_on_disagreement",)),
    dict(id="bio-cc-not-scanned", title="recipient addresses passed to the bio scan",
         file=PLAINMAIL,
         patches=(("            display_names=recipient_display_names(recipients + cc_list),\n",
                   "            display_names=recipients + cc_list,  # MUTATION\n"),),
         tests=(CMB + "TestMailCriteria::test_cc_and_to_addresses_never_scanned",)),
    dict(id="bio-govern-floor", title="bio REVIEW no longer floored by govern()",
         file=PLAINMAIL,
         patches=(('        if sealed is not None and is_review(sealed.get("decision")):\n',
                   '        if False:  # MUTATION\n'),),
         tests=(CMB + "TestMailCriteria::test_clinical_review_never_softens_govern_block",)),
    dict(id="bio-phrase-hit-canonical", title="phrase_hit raw-only (#49 matcher reverted)",
         file=BIOPOL,
         patches=(('    canon_blob = " " + canonical_text(blob) + " "\n',
                   '    return None  # MUTATION\n    canon_blob = " " + canonical_text(blob) + " "\n'),),
         tests=(CMB + "TestMatcherTightenOnly::test_phrase_hit_raw_and_canonical",)),
    # ---- 3DM tighten-only (Pinky's test design) --------------------------
    dict(id="3dm-voucher-reopens", title="voucher reopens a 3DM solver BLOCK", file=STACK,
         patches=(("                decision = tightened\n\n        # ---- e) CLF-CBF-QP",
                   "                decision = decision if opts.get('approval_voucher') else tightened  # MUTATION\n\n        # ---- e) CLF-CBF-QP"),),
         tests=(TDM + "test_voucher_can_never_reopen_3dm_block",)),
    dict(id="3dm-later-stage-loosens", title="healthy 3DM run on REVIEW/BLOCK resets it to ALLOW", file=STACK,
         patches=(('        solver_ok = decision == "ALLOW" and (\n',
                   '        solver_ok = True and (  # MUTATION\n'),
                  ("            dm_reason = self._3dm_failure_reason(solver)\n",
                   "            dm_reason = self._3dm_failure_reason(solver)\n"
                   "            if dm_reason is None:\n                decision = 'ALLOW'  # MUTATION\n")),
         tests=(TDM + "test_review_and_block_never_loosened_by_any_later_stage",)),
    dict(id="anchor-guard-loosens", title="anchor guard ALLOW resets REVIEW/BLOCK to ALLOW", file=STACK,
         patches=(('            if verdict != "ALLOW":\n                if "audit_anchor_lag" not in reasons:',
                   '            if verdict == "ALLOW":\n                decision = "ALLOW"  # MUTATION\n'
                   '            if verdict != "ALLOW":\n                if "audit_anchor_lag" not in reasons:'),),
         tests=(TDM + "test_review_and_block_never_loosened_by_any_later_stage",)),
    dict(id="tighten-loosens", title="_tighten returns the floor (can loosen)", file=STACK,
         patches=(('            return cur if cur in rank else "BLOCK"\n',
                   '            return floor  # MUTATION\n'),),
         tests=(TDM + "test_tighten_never_loosens_exhaustive",)),
]

# ---- Partner-mailbox Gmail drafts sink (feat/partner-mailbox-drafts) ------
PD = "src/governed_stack/mail_relay_gmail_sink.py"
PDT = "tests/test_mail_relay_gmail_sink.py::"
CASES += [
    dict(id="pd-endpoint-guard", title="drafts_create_only lets any endpoint through", file=PD,
         patches=(("        if method != ALLOWED_METHOD or url != GMAIL_DRAFTS_CREATE_URL:\n            raise ProviderError(KIND_REFUSED_ENDPOINT)\n",
                   "        if False:  # MUTATION\n            raise ProviderError(KIND_REFUSED_ENDPOINT)\n"),),
         tests=(PDT + "TestNoSendPath::test_guard_refuses_every_other_endpoint_before_transport",)),
    dict(id="pd-recipient-binding", title="approval row content/recipients not compared", file=PD,
         patches=(("        if any(i.get(k) != v for k, v in expected.items()):\n",
                   "        if False:  # MUTATION\n"),
                  ('        if i.get("recipients_sha256") != rdigest or i.get("recipient_count") != len(a.to) + len(a.cc):\n',
                   "        if False:  # MUTATION\n")),
         tests=(PDT + "TestRecipients::test_recipient_tamper_with_recomputed_hash_refused",
                PDT + "TestRecipients::test_added_cc_refused")),
    dict(id="pd-expiry", title="expired approval accepted", file=PD,
         patches=(("        if not isinstance(exp, (int, float)) or float(self.clock()) >= float(exp):\n",
                   "        if False:  # MUTATION\n"),),
         tests=(PDT + "TestExpiryAndReuse::test_expired_approval_refused_no_call",)),
    dict(id="pd-reuse", title="second approval for one ALLOW accepted", file=PD,
         patches=(("                elif _approval_rows(storage, entry_id):\n",
                   "                elif False:  # MUTATION\n"),),
         tests=(PDT + "TestExpiryAndReuse::test_second_approval_for_same_allow_refused",)),
    dict(id="pd-idempotency", title="completed upload not detected", file=PD,
         patches=(('        if hist["uploaded"]:\n', "        if False:  # MUTATION\n"),),
         tests=(PDT + "TestIdempotency::test_retrying_same_approval_creates_one_draft",)),
    dict(id="pd-pending", title="unfinished/unknown upload retried", file=PD,
         patches=(('        if hist["unknown"]:\n', "        if False:  # MUTATION\n"),),
         tests=(PDT + "TestPendingRowFlagged::test_crash_mid_create_leaves_flagged_pending_row",
                PDT + "TestFailuresFailClosed::test_5xx_is_block_outcome_unknown_audited_and_never_retried")),
    dict(id="pd-pre-row", title="API call made without a pre-row", file=PD,
         patches=(("            return None  # no pre-row, no API call\n",
                   "            pending = (\"none\", \"none\")  # MUTATION\n"),),
         tests=(PDT + "TestFailuresFailClosed::test_pre_row_failure_means_no_call",)),
    dict(id="pd-post-row", title="success reported without completion row", file=PD,
         patches=(("            out.update(ok=False, decision=\"BLOCK\", status=AUDIT_FAILED, audit_entry_id=None,\n",
                   "            out.update(audit_entry_id=None,  # MUTATION\n"),),
         tests=(PDT + "TestFailuresFailClosed::test_post_row_failure_is_not_success_and_is_flagged",)),
    dict(id="pd-error-digest", title="raw exception text stored", file=PD,
         patches=(("                kind, err = KIND_TIMEOUT, error_digest(exc)\n",
                   "                kind, err = KIND_TIMEOUT, {\"raw\": str(exc)}  # MUTATION\n"),),
         tests=(PDT + "TestFailuresFailClosed::test_crafted_exception_text_never_stored",)),
    dict(id="pd-chain", title="broken audit chain ignored", file=PD,
         patches=(("        if not chain_ok:\n            return self._refuse(out, [R_PREFIX + \"audit_chain_invalid\"], a)\n",
                   "        if False:  # MUTATION\n            return self._refuse(out, [R_PREFIX + \"audit_chain_invalid\"], a)\n"),),
         tests=(PDT + "TestFailuresFailClosed::test_broken_chain_refused",)),
    dict(id="pd-allowlist", title="partner allowlist skipped", file=PD,
         patches=(("            reasons = check_allowlist(draft, self.allowlist)\n",
                   "            reasons = []  # MUTATION\n"),),
         tests=(PDT + "TestRecipients::test_recipient_outside_partner_allowlist_refused",)),
    dict(id="pd-decision", title="non-ALLOW input accepted by deliver", file=PD,
         patches=(("        if not isinstance(a, DraftApproval):\n",
                   "        if a is None:  # MUTATION\n"),),
         tests=(PDT + "TestNonAllowCreatesNothing::test_review_envelope_refused_at_seal_and_at_deliver",)),

    # ---- decision normalisation (decision_norm) + #64 wildcard/readiness follow-ups ----
    dict(id="dn-unknown-open", title="non-string decision normalised as ok", file=DN,
         patches=(("    if not isinstance(value, str):\n        return BLOCK, False\n",
                   "    if not isinstance(value, str):\n        return str(value), True  # MUTATION\n"),),
         tests=(DNT + "test_unknown_values_are_block_not_ok",)),
    dict(id="dn-allow-trusted", title="mis-spelt ALLOW honoured", file=DN,
         patches=(("        if upper in _EXACT_ONLY and value != upper:\n            return BLOCK, False\n", ""),),
         tests=(DNT + "test_misspelt_loosening_value_is_not_trusted",)),
    dict(id="dn-post-init", title="BioPolicyResult stops normalising", file=BIOPOL,
         patches=(("        self.decision = decision\n        if not ok:\n",
                   "        if not ok:  # MUTATION\n"),),
         tests=(DNT + "test_result_unknown_becomes_block_with_reason_and_code",)),
    dict(id="dn-keep-hard-code", title="unknown decision overwrites a hard-block error_code", file=BIOPOL,
         patches=(("            if self.error_code is None:\n                self.error_code = UNKNOWN_DECISION_ERROR\n",
                   "            self.error_code = UNKNOWN_DECISION_ERROR  # MUTATION\n"),),
         tests=(DNT + "test_result_unknown_keeps_hard_block_code",)),
    dict(id="dn-tighten-stack", title="tighten_decision trusts a raw stack decision", file=BIOPOL,
         patches=(("    sd = canonical_decision(stack_decision)\n",
                   "    sd = (stack_decision or \"BLOCK\").upper()  # MUTATION\n"),),
         tests=(DNT + "test_tighten_decision_bad_stack_decision_is_block",)),
    dict(id="dn-voucher-block", title="voucher path ignores a BLOCK-ish decision", file=BIOPOL,
         patches=(("        or is_block(policy.decision)\n        or is_block(decision)\n    ):",
                   "        or is_block(policy.decision)\n    ):  # MUTATION\n"),),
         tests=(DNT + "test_voucher_never_opens_a_misspelt_or_unknown_decision",)),
    dict(id="dn-voucher-canonical", title="voucher path returns a raw decision string", file=BIOPOL,
         patches=(("    decision = canonical_decision(decision)\n    if not approval_voucher:\n",
                   "    if not approval_voucher:  # MUTATION\n"),),
         tests=(DNT + "test_voucher_never_opens_a_misspelt_or_unknown_decision",)),
    dict(id="dn-semantic-block", title="apply_semantic_tighten compares BLOCK exactly", file="src/governed_stack/bio_semantic.py",
         patches=(("    if is_block(policy.decision):\n        # Structural HARD BLOCK stays",
                   "    if policy.decision == \"BLOCK\":  # MUTATION\n        # Structural HARD BLOCK stays"),),
         tests=(DNT + "test_semantic_tighten_on_mutated_result",)),
    dict(id="64-wildcard", title="allowlist parser accepts *@domain", file=SM,
         patches=(('"*" in e or not _PLAIN_ADDR_RE.match(e)', 'False  # MUTATION\n        or not _PLAIN_ADDR_RE.match(e)'),),
         tests=(RP + "TestParseRecipientAllowlist::test_wildcards_rejected_everywhere",)),
    dict(id="64-compose-ready", title="compose healthcheck probes /health, not /ready", file=COMPOSE,
         patches=(("GET /ready HTTP/1.0", "GET /health HTTP/1.0"),),
         tests=(RP + "TestSidecarDraftPolicy::test_compose_healthcheck_runs_ready_and_tracks_the_policy",)),
    # ---- audit single-writer lock (flock sidecar + BEGIN IMMEDIATE) -------
    dict(id="awl-no-lock", title="append holds neither the flock nor BEGIN IMMEDIATE", file=ENGINE,
         patches=(("        with self._chain_lock, self._writer_lock():\n",
                   "        with self._chain_lock:  # MUTATION\n"),
                  ('            conn.execute("BEGIN IMMEDIATE")\n',
                   "            pass  # MUTATION\n")),
         tests=(AWL + "test_multiprocess_writers_never_fork_the_chain",
                AWL + "test_lock_timeout_fails_closed_and_writes_nothing")),
    dict(id="awl-no-flock", title="writer lock never takes the flock", file=ENGINE,
         patches=(("                    _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)\n                    break\n",
                   "                    break  # MUTATION\n"),),
         tests=(AWL + "test_lock_timeout_fails_closed_and_writes_nothing",
                AWL + "test_engine_turns_lock_timeout_into_audited_block")),
    dict(id="awl-timeout-skips-lock", title="lock timeout proceeds unlocked instead of raising", file=ENGINE,
         patches=(('                        raise AuditWriterLockTimeout(\n'
                   '                            "audit writer lock not acquired within timeout"\n'
                   '                        ) from None\n',
                   "                        break  # MUTATION\n"),),
         tests=(AWL + "test_lock_timeout_fails_closed_and_writes_nothing",
                AWL + "test_engine_turns_lock_timeout_into_audited_block")),
    dict(id="awl-cached-tip", title="append links to this object's cached tip, not the DB tip", file=ENGINE,
         patches=(('                    prev_hash = tip["entry_hash"]\n'
                   '                    last_ts = float(tip["timestamp"] or 0.0)\n',
                   "                    prev_hash = self._last_hash  # MUTATION\n"
                   "                    last_ts = self._last_ts\n"),),
         tests=(AWL + "test_multiprocess_writers_never_fork_the_chain",
                AWL + "test_two_storages_in_one_process_threads_never_fork_the_chain")),
    dict(id="awl-engine-reason", title="engine drops the audit_writer_lock_timeout reason", file=ENGINE,
         patches=(('                    if lock_timeout:\n'
                   '                        policy_reasons.append("audit_writer_lock_timeout")\n',
                   "                    pass  # MUTATION\n"),),
         tests=(AWL + "test_engine_turns_lock_timeout_into_audited_block",)),
    dict(id="awl-no-begin-immediate", title="append reads the tip outside a BEGIN IMMEDIATE transaction", file=ENGINE,
         patches=(('            conn.execute("BEGIN IMMEDIATE")\n',
                   "            pass  # MUTATION\n"),),
         tests=(AWL + "test_begin_immediate_serialises_a_writer_without_the_flock",)),
    dict(id="awl-anchor-cached-seq", title="anchor seq counts this object's appends, not the DB's", file=ENGINE,
         patches=(("            self._seq = seq + 1\n", "            self._seq += 1  # MUTATION\n"),),
         tests=(AWL + "test_voucher_consume_and_anchor_stay_atomic_under_concurrent_writers",)),
]

