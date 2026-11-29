"""Mutation cases for scripts/mutation_check.py.

Each case undoes one fix (patches: exact (old, new) pairs, each anchor must
occur exactly once) and names the tests that must go RED. Cases come from the
error-digest PRs: #51 (keyed digest on every path), #52 (hardening), #53
(class allowlist) and the sqlite3 allowlist follow-up. When a fix's code moves,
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
MR = "src/governed_stack/mail_relay.py"
SM = "src/governed_stack/sealed_mail.py"
COMPOSE = "deploy/no-creds/docker-compose.yml"
RB = "tests/test_mail_relay_boundary.py::"
CB = "tests/test_credential_boundary.py::"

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
]
