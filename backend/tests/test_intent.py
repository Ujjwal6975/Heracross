from app.intent import intended_sources, is_intended, load_intent


def test_repo_intent_declares_the_seven_required_flows():
    assert len(load_intent()) == 7


def test_is_intended_matches_source_target_and_port():
    assert is_intended("hx-app/api", "hx-data/db", 5432)
    assert not is_intended("hx-dmz/web", "hx-data/db", 5432)
    assert not is_intended("hx-app/api", "hx-data/db", 6379)


def test_intended_sources_for_db_are_api_and_worker():
    assert {f.source for f in intended_sources("hx-data/db")} == {"hx-app/api", "hx-app/worker"}
