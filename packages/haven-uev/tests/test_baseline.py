from conftest import World


def test_authentic_evidence(world: World):
    rep, c = world.assess()
    for cid in ("UEV-01", "UEV-02", "UEV-05", "UEV-06", "UEV-10"):
        assert c[cid]["status"] == "PASS", (cid, c[cid])
    assert rep["implemented_scope"]["status"] == "PASS"
    assert rep["overall"] == "INDETERMINATE"
