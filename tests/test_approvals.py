from app import approvals


def test_roundtrip():
    ph = approvals.plan_hash("diff A")
    a = approvals.issue("x:pb", ph)
    assert approvals.check(a["token"], "x:pb", ph) == (True, "ok")


def test_plan_changed_or_wrong_finding():
    a = approvals.issue("x:pb", approvals.plan_hash("diff A"))
    assert not approvals.check(a["token"], "x:pb", approvals.plan_hash("diff B"))[0]
    assert not approvals.check(a["token"], "y:pb", approvals.plan_hash("diff A"))[0]


def test_expired_and_malformed():
    ph = approvals.plan_hash("p")
    a = approvals.issue("x:pb", ph, ttl=-1)
    assert approvals.check(a["token"], "x:pb", ph) == (False, "token expired")
    assert approvals.check("garbage", "x:pb", ph)[1] == "malformed token"
