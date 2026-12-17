from app.config import Settings


def make(**kwargs) -> Settings:
    return Settings(_env_file=None, **kwargs)


def test_missing_values_are_reported(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("JWT_SECRET", raising=False)
    errors = make().startup_errors()
    assert any("DATABASE_URL" in e for e in errors)
    assert any("JWT_SECRET" in e for e in errors)


def test_weak_jwt_secret_rejected():
    errors = make(database_url="postgresql://x", jwt_secret="short").startup_errors()
    assert any("JWT_SECRET" in e for e in errors)


def test_wildcard_cors_rejected():
    errors = make(database_url="postgresql://x", jwt_secret="a" * 40, cors_origins="*").startup_errors()
    assert any("CORS" in e for e in errors)


def test_valid_config_has_no_errors():
    s = make(database_url="postgresql://x", jwt_secret="a" * 40, cors_origins="http://a.com, http://b.com")
    assert s.startup_errors() == []
    assert s.cors_origin_list == ["http://a.com", "http://b.com"]
