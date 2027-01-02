# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Alexkkkkk
# Licensed under the MIT License - see the LICENSE file for details.
"""Tests for the free-only OpenRouter backend - no Qt, no network.

Run:  python -m pytest tests/test_ai_openrouter.py -v
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from mountfile import ai
from mountfile.ai import openrouter


def _catalogue(*entries):
    return {"data": list(entries)}


def _entry(model_id, prompt="0", completion="0", modality="text->text", context=1000):
    return {
        "id": model_id,
        "pricing": {"prompt": prompt, "completion": completion},
        "architecture": {"modality": modality},
        "context_length": context,
    }


def test_is_free_requires_the_suffix():
    assert openrouter.is_free("nvidia/nemotron-3-ultra-550b-a55b:free") is True
    assert openrouter.is_free("openai/gpt-4o") is False
    assert openrouter.is_free("") is False
    assert openrouter.is_free(None) is False


def test_default_chain_is_free_only():
    assert openrouter.DEFAULT_MODELS
    assert all(openrouter.is_free(model) for model in openrouter.DEFAULT_MODELS)
    assert len(set(openrouter.DEFAULT_MODELS)) == len(openrouter.DEFAULT_MODELS)


def test_catalogue_filter_drops_paid_and_non_text_routes():
    payload = _catalogue(
        _entry("paid/model:free", prompt="0.5"),
        _entry("paid/model2:free", completion="0.5"),
        _entry("music/model", modality="text->text+audio"),
        _entry("paid/no-suffix", modality="text->text"),
        _entry("small/free:free", context=100),
        _entry("big/free:free", context=1000000),
    )
    models = openrouter.free_models_from_payload(payload)
    assert [m.id for m in models] == ["big/free:free", "small/free:free"]


def test_catalogue_filter_survives_broken_payload():
    assert openrouter.free_models_from_payload({}) == []
    assert openrouter.free_models_from_payload({"data": "nope"}) == []
    assert openrouter.free_models_from_payload({"data": [None, 5]}) == []
    assert openrouter.free_models_from_payload(None) == []


def test_model_chain_puts_settings_model_first_and_drops_paid(tmp_path):
    cache = tmp_path / "cache.json"
    cache.write_text(json.dumps({"models": ["cached/free:free"]}), encoding="utf-8")
    chain = openrouter.model_chain(
        {
            "ai_model": "chosen/free:free",
            "ai_openrouter_models": "second/free:free, openai/gpt-4o ,,",
        }
    )
    # ai_model wins, the override keeps only free IDs, the cache is ignored
    # while MOUNTFILE_OPENROUTER_CACHE points elsewhere.
    assert chain[0] == "chosen/free:free"
    assert chain[1] == "second/free:free"
    assert "openai/gpt-4o" not in chain
    assert all(openrouter.is_free(model) for model in chain)
    assert len(set(chain)) == len(chain)


def test_cached_models_are_read_when_the_env_points_at_the_file(tmp_path, monkeypatch):
    cache = tmp_path / "cache.json"
    cache.write_text(
        json.dumps({"models": ["cached/free:free", "paid/model"]}), encoding="utf-8"
    )
    monkeypatch.setenv(openrouter.CACHE_ENV, str(cache))
    assert openrouter.load_cached() == ["cached/free:free"]
    chain = openrouter.model_chain({})
    assert chain[0] == "cached/free:free"


def test_load_cached_ignores_missing_and_malformed_files(tmp_path, monkeypatch):
    monkeypatch.setenv(openrouter.CACHE_ENV, str(tmp_path / "missing.json"))
    assert openrouter.load_cached() == []
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    monkeypatch.setenv(openrouter.CACHE_ENV, str(broken))
    assert openrouter.load_cached() == []


def test_analyze_without_key_reports_the_key_not_a_network_error(monkeypatch):
    # CI may expose OPENROUTER_API_KEY for integration jobs. This unit test
    # specifically verifies the unconfigured path and must never make a call.
    monkeypatch.setattr(openrouter, "env_api_key", lambda: "")
    result = openrouter.OpenRouterBackend(api_key="").analyze("x.bin", b"data")
    assert result.ok is False
    assert "OPENROUTER_API_KEY" in result.error


def test_analyze_refuses_plaintext_transport_for_a_remote_endpoint():
    backend = openrouter.OpenRouterBackend(
        api_key="sk-or-test", base_url="http://example.com/api/v1"
    )
    result = backend.analyze("x.bin", b"data")
    assert result.ok is False
    assert "HTTPS" in result.error


def test_analyze_uses_the_first_model_and_keeps_the_key_out_of_the_result(monkeypatch):
    seen = {}

    def fake_post(url, payload, headers=None, timeout=None):
        seen["url"] = url
        seen["payload"] = payload
        seen["key"] = (headers or {}).get("Authorization")
        body = {"choices": [{"message": {"content": "  FAT32, 2 раздела  "}}]}
        return body, "", 200, ""

    monkeypatch.setattr(openrouter, "_post", fake_post)
    backend = openrouter.OpenRouterBackend(api_key="sk-or-secret")
    result = backend.analyze("dump.bin", b"\x00" * 16, prompt="что это?")
    assert result.ok is True
    assert result.text == "FAT32, 2 раздела"
    assert result.model == openrouter.DEFAULT_MODELS[0]
    assert seen["url"] == openrouter.BASE_URL + "/chat/completions"
    assert seen["payload"]["model"] == openrouter.DEFAULT_MODELS[0]
    assert seen["key"] == "Bearer sk-or-secret"
    assert "sk-or-secret" not in json.dumps(result.to_dict())


def test_analyze_falls_over_to_the_next_free_model_on_429(monkeypatch):
    calls = []
    slept = []

    def fake_post(url, payload, headers=None, timeout=None):
        calls.append(payload["model"])
        if len(calls) == 1:
            return None, "HTTP 429: rate limited", 429, "0.25"
        body = {"choices": [{"message": {"content": "ok"}}]}
        return body, "", 200, ""

    monkeypatch.setattr(openrouter, "_post", fake_post)
    backend = openrouter.OpenRouterBackend(
        api_key="k", models=("a/free:free", "b/free:free"), sleeper=slept.append
    )
    result = backend.analyze("x.bin", b"data")
    assert result.ok is True
    assert result.model == "b/free:free"
    assert calls == ["a/free:free", "b/free:free"]
    assert slept == [0.25]


def test_retry_after_is_capped_so_a_gui_thread_is_never_parked():
    assert openrouter._retry_delay("") == 0.0
    assert openrouter._retry_delay("nonsense") == 0.0
    assert openrouter._retry_delay("-5") == 0.0
    assert openrouter._retry_delay("1") == 1.0
    assert openrouter._retry_delay("9999") == openrouter.MAX_BACKOFF


def test_a_hard_error_does_not_walk_the_whole_chain(monkeypatch):
    calls = []

    def fake_post(url, payload, headers=None, timeout=None):
        calls.append(payload["model"])
        return None, "HTTP 401: no auth", 401, ""

    monkeypatch.setattr(openrouter, "_post", fake_post)
    backend = openrouter.OpenRouterBackend(
        api_key="bad", models=("a/free:free", "b/free:free", "c/free:free")
    )
    result = backend.analyze("x.bin", b"data")
    assert result.ok is False
    assert calls == ["a/free:free"]
    assert "401" in result.error


def test_all_models_failing_names_them_in_the_error(monkeypatch):
    def fake_post(url, payload, headers=None, timeout=None):
        return None, "HTTP 429: rate limited", 429, ""

    monkeypatch.setattr(openrouter, "_post", fake_post)
    backend = openrouter.OpenRouterBackend(
        api_key="k", models=("a/free:free", "b/free:free"), sleeper=lambda _s: None
    )
    result = backend.analyze("x.bin", b"data")
    assert result.ok is False
    assert "a/free:free" in result.error and "b/free:free" in result.error
    assert result.bytes_read == 4


def test_paid_model_ids_never_reach_the_chain():
    backend = openrouter.OpenRouterBackend(
        api_key="k", models=("openai/gpt-4o", "a/free:free")
    )
    assert backend.models == ("a/free:free",)
    empty = openrouter.OpenRouterBackend(api_key="k", models=("openai/gpt-4o",))
    result = empty.analyze("x.bin", b"data")
    assert result.ok is False
    assert "--refresh" in result.error


def test_backend_is_registered_in_the_shared_registry():
    label, factory = ai.BACKENDS["openrouter"]
    assert label == openrouter.OpenRouterBackend.label
    built = factory({"ai_backend": "openrouter", "ai_api_key": "k"})
    assert isinstance(built, openrouter.OpenRouterBackend)
    assert built.available() is True


def test_settings_build_a_backend_from_the_environment_key(monkeypatch):
    monkeypatch.setenv(openrouter.API_KEY_ENV, "sk-or-env")
    built = ai.build_backend({"ai_backend": "openrouter"})
    assert isinstance(built, openrouter.OpenRouterBackend)
    assert built.api_key == "sk-or-env"
    monkeypatch.delenv(openrouter.API_KEY_ENV, raising=False)
    assert ai.build_backend({"ai_backend": "openrouter"}).api_key == ""


def test_refresh_writes_only_free_models(tmp_path, monkeypatch):
    payload = _catalogue(_entry("free/model:free", context=5000), _entry("paid/model"))

    def fake_get(url, headers=None, timeout=None):
        assert url == openrouter.MODELS_URL
        return payload, ""

    monkeypatch.setattr(openrouter, "_get_json", fake_get)
    target = tmp_path / "chain.json"
    result = openrouter.refresh(path=str(target))
    assert result["ok"] is True
    assert result["models"] == ["free/model:free"]
    assert json.loads(target.read_text(encoding="utf-8")) == {
        "models": ["free/model:free"]
    }


def test_refresh_reports_a_network_error(tmp_path, monkeypatch):
    monkeypatch.setattr(
        openrouter, "_get_json", lambda *a, **k: (None, "Нет соединения: timeout")
    )
    result = openrouter.refresh(path=str(tmp_path / "chain.json"))
    assert result["ok"] is False
    assert "Нет соединения" in result["error"]


def test_cli_prints_the_chain(monkeypatch, capsys):
    monkeypatch.setattr(openrouter, "load_cached", lambda *a, **k: [])
    assert openrouter._main([]) == 0
    out = capsys.readouterr().out
    assert openrouter.DEFAULT_MODELS[0] in out


def test_dotenv_supplies_the_key_and_never_overrides_the_shell(tmp_path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# комментарий\nexport OPENROUTER_API_KEY='sk-or-from-file'\n"
        "MOUNTFILE_OPENROUTER_CACHE=/tmp/ignored.json\nOTHER=1\n",
        encoding="utf-8",
    )
    monkeypatch.delenv(openrouter.API_KEY_ENV, raising=False)
    assert openrouter.load_dotenv(str(env_file)) == str(env_file)
    # .env is read, only documented keys are taken, quotes are stripped
    assert os.environ[openrouter.API_KEY_ENV] == "sk-or-from-file"
    assert "OTHER" not in os.environ
    # an exported shell variable wins over the file
    monkeypatch.setenv(openrouter.API_KEY_ENV, "sk-or-from-shell")
    openrouter.load_dotenv(str(env_file))
    assert openrouter.env_api_key() == "sk-or-from-shell"


def test_dotenv_is_optional_everywhere(tmp_path, monkeypatch):
    monkeypatch.delenv(openrouter.API_KEY_ENV, raising=False)
    assert openrouter.load_dotenv(str(tmp_path / "absent.env")) == ""
    backend = openrouter.OpenRouterBackend(api_key="")
    assert backend.available() is False


def test_backend_reads_the_key_from_the_environment(monkeypatch):
    monkeypatch.setenv(openrouter.API_KEY_ENV, "sk-or-env")
    assert openrouter.OpenRouterBackend().api_key == "sk-or-env"
