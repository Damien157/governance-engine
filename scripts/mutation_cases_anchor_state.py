"""Mutation cases for the verifier-side anchor state and the audit_anchor.py CLI.

Kept in its own module (loaded by ``mutation_check.load_cases``) so it does not
share lines with the other cases in mutation_cases.py. Same rules: each case
undoes one fix; the named tests must be GREEN on the real tree and RED with the
patch applied; a stale anchor fails loudly.
"""
from __future__ import annotations

from typing import Any, Dict, List

AA = "src/governed_stack/audit_anchor.py"
AS = "src/governed_stack/anchor_state.py"
CLI = "scripts/audit_anchor.py"
ST = "tests/test_audit_anchor_state.py::"
R = "tests/test_audit_anchor_rekor.py::"

CASES: List[Dict[str, Any]] = [
    # ---- verifier-side anchor state + CLI (feat/anchor-checkpoint-state) ----
    dict(id='anchorstate-check-not-called', title='verifier never consults the state file', file=AA,
         patches=(('        if state is not None:\n            _check_state(state, cid, snap.hashes, mine, rekor is not None, out)',
                   '        if False:  # MUTATION\n            _check_state(state, cid, snap.hashes, mine, rekor is not None, out)'),),
         tests=(ST + 'test_anchor_store_and_db_rolled_back_together', ST + 'test_missing_state_file_fails_closed_unless_init', R + 'test_offline_rollback_is_caught_by_verifier_state',)),
    dict(id='anchorstate-rows-fewer-ignored', title='state does not notice fewer rows than last verified', file=AS,
         patches=(('        if n < saved.row_count:',
                   '        if False:  # MUTATION'),),
         tests=(ST + 'test_anchor_store_and_db_rolled_back_together',)),
    dict(id='anchorstate-anchors-fewer-ignored', title='state does not notice a shorter anchor list', file=AS,
         patches=(('        if k < saved.anchors_checked:',
                   '        if False:  # MUTATION'),),
         tests=(ST + 'test_anchor_store_and_db_rolled_back_together',)),
    dict(id='anchorstate-fork-ignored', title='state does not notice a fork of the verified chain', file=AS,
         patches=(('        elif saved.row_count > 0 and hashes[saved.row_count - 1] != saved.chain_head_hash:',
                   '        elif False:  # MUTATION'),),
         tests=(ST + 'test_fork_with_valid_anchors_from_a_compromised_anchor_key',)),
    dict(id='anchorstate-rekor-index-ignored', title='state does not notice a lower Rekor logIndex', file=AS,
         patches=(('            if rekor_log_index is None or rekor_log_index < saved.rekor_log_index:',
                   '            if False:  # MUTATION'),),
         tests=(ST + 'test_rekor_index_going_down_or_vanishing_fails', R + 'test_offline_rollback_is_caught_by_verifier_state',)),
    dict(id='anchorstate-missing-file-passes', title='a missing state file is a pass (delete = reset)', file=AS,
         patches=(('            return [] if self.allow_create else ["state_missing"]',
                   '            return []  # MUTATION'),),
         tests=(ST + 'test_missing_state_file_fails_closed_unless_init', ST + 'test_cli_state_with_file_sink_and_deleted_state_is_not_a_reset',)),
    dict(id='anchorstate-advances-on-failed-run', title='state advances even when the run failed', file=AA,
         patches=(('    if not clean_before:',
                   '    if False:  # MUTATION'),),
         tests=(ST + 'test_state_unchanged_after_a_failed_run',)),
    dict(id='anchorstate-commit-lowers', title='commit may lower the saved state', file=AS,
         patches=(('                if (cur.row_count, cur.anchors_checked) > (cp.row_count, cp.anchors_checked):',
                   '                if False:  # MUTATION'),),
         tests=(ST + 'test_state_advances_and_never_goes_backwards',)),
    dict(id='anchorstate-perm-check-dropped', title='group/world-writable state file accepted', file=AS,
         patches=(('        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):',
                   '        if False:  # MUTATION'),),
         tests=(ST + 'test_group_or_world_writable_state_fails_closed',)),
    dict(id='anchorstate-checksum-ignored', title='corrupt state file accepted', file=AS,
         patches=(('    if claimed != _digest(doc):',
                   '    if False:  # MUTATION'),),
         tests=(ST + 'test_corrupt_state_fails_closed',)),
    dict(id='anchorstate-cli-state-not-wired', title='CLI ignores --state-file', file=CLI,
         patches=(('                state=(AnchorStateStore(str(args.state_file), allow_create=args.init_state)\n                       if args.state_file else None),',
                   '                state=None,  # MUTATION'),),
         tests=(ST + 'test_cli_git_sink_publish_verify_state_and_rollback',)),
    dict(id='anchorstate-unreachable-passes', title='unreachable anchor store reported as valid', file=AA,
         patches=(('        out["reasons"].append(f"anchor_store_unreachable:{detail}")\n',
                   '        out["valid"] = True  # MUTATION\n'),),
         tests=(ST + 'test_unreachable_store_fails_closed_and_leaves_state', ST + 'test_cli_unreachable_remote_fails_closed_for_publish_and_verify',)),
    dict(id='anchorstate-cli-publish-error-passes', title='CLI publish error exits 0', file=CLI,
         patches=(('        res = {"valid": False, "reasons": [f"error:{type(e).__name__}:{e}"]}',
                   '        res = {"valid": True, "reasons": [f"error:{type(e).__name__}:{e}"]}  # MUTATION'),),
         tests=(ST + 'test_cli_unreachable_remote_fails_closed_for_publish_and_verify',)),
]
