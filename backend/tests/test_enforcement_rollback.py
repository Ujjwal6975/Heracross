from app.enforcement import previous_for_rollback
from app.policy_gen import MANAGED_BY_LABEL


def _policy(labels):
    return {"metadata": {"name": "heracross-harden-db", "namespace": "hx-data", "labels": labels}, "spec": {}}


def test_nothing_there_means_nothing_to_restore():
    assert previous_for_rollback(None) is None


def test_heracross_own_policy_is_never_restored():
    # Regression: a double enforcement stored Heracross's own policy as the
    # "previous" one, so every later rollback re-applied the same block.
    assert previous_for_rollback(_policy({MANAGED_BY_LABEL: "heracross"})) is None


def test_someone_elses_policy_is_restored():
    theirs = _policy({"team": "platform"})
    assert previous_for_rollback(theirs) is theirs
    unlabeled = _policy(None)
    assert previous_for_rollback(unlabeled) is unlabeled
