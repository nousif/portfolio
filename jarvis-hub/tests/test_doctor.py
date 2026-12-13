from hub.doctor import recommend, report, write_models


def test_recommendations_scale_with_vram_and_ram():
    assert recommend(16, 32)[0] == "qwen2.5:14b"
    assert recommend(8, 16)[0] == "qwen2.5:7b"
    assert recommend(None, 32)[0] == "qwen2.5:3b"
    assert recommend(None, 8)[0] == "qwen2.5:1.5b"


def test_report_never_shows_key_values(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "super-secret-value-123")
    text, info = report()
    assert "super-secret-value-123" not in text and info["keys"]["GEMINI_API_KEY"] is True


def test_write_models_does_not_overwrite_without_force(tmp_path):
    f = tmp_path / "models.yaml"
    assert "wrote" in write_models(f, "qwen2.5:7b")
    assert "qwen2.5:7b" in f.read_text()
    assert "not overwritten" in write_models(f, "qwen2.5:3b")
    assert "qwen2.5:7b" in f.read_text()
