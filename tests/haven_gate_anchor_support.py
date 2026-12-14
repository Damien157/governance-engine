"""Test support: give a Haven governor a real off-box anchor.

Since the gate requires an off-box anchor at start-up (no anchor configured
halts the governor with ``anchor:required``), gate tests that are not about the
anchor itself attach a file-sink anchor here. The audit DB is initialised
without the gate if it does not exist yet, and the anchor is published only
when the sink is still empty, so a restart checks against the anchor that was
published before, as a real deployment would.
"""
from __future__ import annotations

import os
from pathlib import Path

from governed_stack import GovernedStack
from governed_stack import audit_anchor as aa
from governed_stack.anchor_key import AnchorPublicKey, AnchorSigningKey
from governed_stack.haven_anchor import OffboxAnchorCheck
from governed_stack.remote_signer import PublicKeyOnlyProvider

_ANCHOR_KEYS: dict = {}


def anchor_key_for(sink_path) -> AnchorSigningKey:
    key = str(sink_path)
    if key not in _ANCHOR_KEYS:
        _ANCHOR_KEYS[key] = AnchorSigningKey.generate()
    return _ANCHOR_KEYS[key]


def attach_test_anchor(gov, db_path, crypto, sink_dir=None):
    """Attach a file-sink off-box anchor to ``gov`` and return it."""
    db_path = str(db_path)
    sink_path = (str(Path(sink_dir) / "test-offbox-anchors.jsonl") if sink_dir
                 else db_path + ".test-anchors.jsonl")
    if not os.path.exists(db_path) or os.path.getsize(db_path) == 0:
        st = GovernedStack(config={"db_path": db_path, "signing_key_path": db_path + ".pem",
                                   "log_level": 40}, crypto=crypto)
        st.engine.storage.close()
    sink = aa.LocalAppendOnlyFileSink(sink_path)
    akey = anchor_key_for(sink_path)
    pub = aa.AnchorPublisher(db_path, sink, akey, PublicKeyOnlyProvider(crypto.public_pem), chain_id="c1")
    if not os.path.exists(sink_path) or os.path.getsize(sink_path) == 0:
        pub.publish()
    # A publisher (not just a verifier), so the gate can anchor every revoke.
    gov.offbox_anchor = OffboxAnchorCheck(publisher=pub, anchor_verifier=AnchorPublicKey(akey.public_pem),
                                          chain_id="c1")
    return gov
