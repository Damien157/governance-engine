"""Start-up check of the local audit chain against the off-box anchor.

Used by the Haven gate when it attaches. All verification is main's:
``audit_anchor.verify_with_sink`` (anchor signatures, linkage, every anchored
head at its row position, truncation, the #35 local head anchor), with the
optional Rekor rollback reference (``audit_anchor.RekorCheck`` with a
``RekorClient`` as ``reference_source``: the newest entry for the anchor key)
and the optional verifier-side high-water mark (``anchor_state``).

Configuration lives on the governor (``governor.offbox_anchor``), set before
``GovernedStack(..., haven_governor=gov)``, so ``stack.py`` is unchanged.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

REFERENCE_UNAVAILABLE = "reference_unavailable"
_BIG = 2**62


class _ReadRecorder:
    """Delegates to a sink and remembers why read_all() failed, so the check
    can tell an unavailable store (AnchorUnavailable) from a corrupt one."""

    def __init__(self, sink: Any) -> None:
        self._sink = sink
        self.error: Optional[BaseException] = None

    def read_all(self) -> Any:
        try:
            return self._sink.read_all()
        except BaseException as exc:
            self.error = exc
            raise

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sink, name)


@dataclass
class OffboxAnchorCheck:
    """What the Haven gate checks at start-up.

    ``sink``: an ``audit_anchor.AnchorSink``; or ``publisher``: an
    ``audit_anchor.AnchorPublisher`` (its sink, anchor signer, audit verifier
    and chain id are used). ``anchor_verifier`` verifies anchor signatures
    (the anchor public key). ``audit_verifier`` defaults to the stack's own
    audit public key. ``rekor``: an ``audit_anchor.RekorCheck``. ``state``: an
    ``anchor_state.AnchorStateStore``.

    The gate anchors every revoke through ``publisher``; a config with only a
    ``sink`` can check the log but not write an anchor, so a revoke on it halts
    the governor (``anchor:revoke_unanchorable``).

    ``on_unreachable``: ``"halt"`` (default, fail closed) or ``"continue"``
    (keep going, record status ``anchor_unreachable``). Any other value halts.
    Only an unavailable store (``audit_anchor.AnchorUnavailable``) or Rekor
    reference counts as unreachable; a corrupt or refusing sink halts either way.
    """

    sink: Any = None
    publisher: Any = None
    anchor_verifier: Any = None
    audit_verifier: Any = None
    chain_id: Optional[str] = None
    rekor: Any = None
    state: Any = None
    on_unreachable: str = "halt"


def _status(status: str, reasons: Optional[List[str]] = None, **extra: Any) -> Dict[str, Any]:
    return {"status": status, "reasons": list(reasons or []), **extra}


def check_offbox_anchor(config: Any, storage: Any) -> Dict[str, Any]:
    """Return ``{"status": ..., "reasons": [...]}``. Never raises.

    status is one of:
    * ``unanchored``: no off-box anchor configured;
    * ``anchored``: main's verifier found the local chain consistent with the
      newest off-box anchor (and the high-water mark, if configured);
    * ``anchor_unreachable``: the sink (or Rekor reference) could not be read
      and ``on_unreachable == "continue"``;
    * ``halt``: the governor must be halted; ``reasons`` are ``anchor:...``.
    """
    try:
        if config is None:
            return _status("unanchored")
        if not isinstance(config, OffboxAnchorCheck):
            return _status("halt", ["anchor:config_invalid"])
        sink = config.sink
        anchor_verifier = config.anchor_verifier
        audit_verifier = config.audit_verifier
        chain_id = config.chain_id
        pub = config.publisher
        if pub is not None:
            sink = sink if sink is not None else getattr(pub, "sink", None)
            anchor_verifier = anchor_verifier if anchor_verifier is not None else getattr(pub, "signer", None)
            audit_verifier = audit_verifier if audit_verifier is not None else getattr(pub, "audit_verifier", None)
            chain_id = chain_id if chain_id is not None else getattr(pub, "chain_id", None)
        if sink is None and config.rekor is None and config.state is None:
            if pub is not None:
                return _status("halt", ["anchor:config_invalid"])
            return _status("unanchored")
        if sink is None or anchor_verifier is None:
            # A Rekor reference or a high-water mark without the anchor store
            # and its key cannot vouch for the chain.
            return _status("halt", ["anchor:config_invalid"])

        from . import audit_anchor as aa
        from .remote_signer import PublicKeyOnlyProvider

        if audit_verifier is None:
            pem = storage.crypto.public_pem
            audit_verifier = PublicKeyOnlyProvider(pem)
        db_path = str(getattr(storage, "db_path", "") or "")
        recorder: Any = _ReadRecorder(sink)
        res = aa.verify_with_sink(
            db_path, recorder,
            anchor_verifier=anchor_verifier,
            audit_verifier=audit_verifier,
            chain_id=chain_id,
            max_unanchored_rows=_BIG,   # rows after the newest anchor are normal
            rekor=config.rekor,
            state=config.state,
        )
        reasons = [str(r) for r in (res.get("reasons") or [])]
        if res.get("valid") is True and not reasons:
            return _status("anchored", state_check=res.get("state_check"),
                           rollback_check=res.get("rollback_check"),
                           last_anchor_row_count=res.get("last_anchor_row_count"))
        if not reasons:
            reasons = ["anchor_result_invalid"]
        # Unreachable means the anchor store did not answer (AnchorUnavailable)
        # or the Rekor reference was unavailable. A sink that answered with
        # something unusable (corrupt, malformed, forbidden) is not "down": it
        # halts even with on_unreachable="continue".
        store_down = isinstance(recorder.error, aa.AnchorUnavailable)
        unreachable = all(
            (store_down and r.startswith("anchor_store_unreachable:")) or REFERENCE_UNAVAILABLE in r
            for r in reasons)
        if unreachable and config.on_unreachable == "continue":
            return _status("anchor_unreachable", ["anchor:" + r for r in reasons])
        return _status("halt", ["anchor:" + r for r in reasons])
    except Exception as exc:
        return _status("halt", [f"anchor:check_error:{type(exc).__name__}"])
