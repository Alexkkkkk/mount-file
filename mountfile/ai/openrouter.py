# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Alexkkkkk
# Licensed under the MIT License - see the LICENSE file for details.
"""OpenRouter backend built exclusively around models served for free.

Every model ID used here ends in ``:free``, so a MountFile workstation cannot
silently start spending credits on a paid route.  The chain is a fixed fallback
list that can be refreshed from ``GET /api/v1/models`` (only ``:free`` IDs whose
prompt *and* completion price are zero survive the filter).  A paid ID is never
accepted from the settings, the cache file or the network.

    export OPENROUTER_API_KEY=sk-or-...
    python -m mountfile.ai.openrouter --list       # show the current chain
    python -m mountfile.ai.openrouter --refresh    # rebuild it from the API

The key is read from the environment or from the ``ai_api_key`` setting, and is
never logged, cached, written to the repository or echoed in an error message.

Free-tier limits (https://openrouter.ai/docs/api-reference/limits): 20 requests
per minute, 50 requests per day with fewer than 10 credits bought, 1000 per day
afterwards.  A ``429`` therefore falls through to the next model instead of
failing the whole analysis, and ``Retry-After`` is honoured with a hard cap so a
GUI thread is never parked on a long sleep.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from .backend import (
    DEFAULT_TIMEOUT,
    AiBackend,
    AiResult,
    _api_key_transport_error,
    _format_unsupported,
    build_prompt,
)

#: OpenAI-compatible root; the backend appends ``/chat/completions``.
BASE_URL = "https://openrouter.ai/api/v1"

#: Public model catalogue, used for the free-model refresh.
MODELS_URL = BASE_URL + "/models"

#: Attribution headers OpenRouter uses for its leaderboards (optional).
APP_TITLE = "MountFile"
APP_URL = "https://alexkkkkk.github.io/mount-file/"

#: Where the key comes from when the settings field is empty.
API_KEY_ENV = "OPENROUTER_API_KEY"

#: Override for the refreshed-list cache file.
CACHE_ENV = "MOUNTFILE_OPENROUTER_CACHE"

#: Longest ``Retry-After`` honoured inline; anything longer just falls through.
MAX_BACKOFF = 5.0

#: How many models of the chain one analysis may try.
MAX_ATTEMPTS = 3

#: Free models are rate limited per account, not per model: a short pause is
#: enough for a burst limit, a daily cap falls through to the next model.
RETRYABLE_STATUS = frozenset({408, 429, 500, 502, 503, 504})

#: Markers of "this exact model is gone / not for you" answers.
_MODEL_MISSING = (
    "no endpoints found",
    "not a valid model",
    "model_not_found",
    "is not available",
    "does not exist",
    "unknown model",
)


@dataclass(frozen=True)
class FreeModel:
    """One free route: the API ID plus what it is good for."""

    id: str
    context_length: int
    note: str


#: OpenRouter's own router over the free pool: priced 0/0 but without ``:free``.
FREE_ROUTER = "openrouter/free"


#: Curated order: a large instructed model first, then long-context fallbacks,
#: then the vision/omni routes, and the auto-router last because it hides which
#: model answered.  Verified against ``GET /api/v1/models`` (pricing 0/0).
DEFAULT_FREE_MODELS = (
    FreeModel("nvidia/nemotron-3-ultra-550b-a55b:free", 1000000, "файл-триаж"),
    FreeModel("baidu/ernie-5.5-flash-preview:free", 1024000, "длинный контекст"),
    FreeModel("google/gemma-4-31b-it:free", 262144, "текст и изображения"),
    FreeModel("particle-ai/particle-1:free", 1048576, "текст и изображения"),
    FreeModel("nvidia/nemotron-3.5-lightning:free", 1000000, "быстрый"),
    FreeModel("google/gemma-4-26b-a4b-it:free", 262144, "лёгкая"),
    FreeModel("nvidia/nemotron-3.5-super-vl:free", 1000000, "видео и изображения"),
    FreeModel("nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free", 256000, "omni"),
    FreeModel("scaledown/toolcall:free", 1000000, "tool-calling"),
    FreeModel("recursive/flint-v1.1:free", 262144, "текст"),
    FreeModel("~recursive/flint-latest:free", 262144, "текст"),
    FreeModel("liquid/lfm-3-1.7b:free", 262144, "крошечная"),
    FreeModel(FREE_ROUTER, 200000, "авто-роутер"),
)

#: The chain used when nothing was refreshed yet.
DEFAULT_MODELS = tuple(model.id for model in DEFAULT_FREE_MODELS)


def load_dotenv(path=None):
    """Read ``KEY=VALUE`` pairs from a ``.env`` file into ``os.environ``.

    Existing variables always win, so a real shell environment is never
    overridden by a stray file.  Only the two keys this module documents are
    taken, ``#`` comments and ``export`` prefixes are tolerated, and the file is
    looked up in the working directory, then the repository root, then the
    per-user config directory.  Returns the path that was read or ``""``.
    """

    candidates = []
    if path:
        candidates.append(path)
    else:
        home = os.path.expanduser("~")
        candidates.extend(
            (
                os.path.join(os.getcwd(), ".env"),
                os.path.join(os.path.dirname(os.path.dirname(__file__)), "..", ".env"),
                os.path.join(
                    os.environ.get("XDG_CONFIG_HOME", os.path.join(home, ".config")),
                    "mount-file",
                    ".env",
                ),
            )
        )
    for candidate in candidates:
        candidate = os.path.abspath(candidate)
        try:
            with open(candidate, encoding="utf-8") as handle:
                lines = handle.readlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, _, value = line.partition("=")
            name = name.strip()
            if name.startswith("export "):
                name = name[len("export ") :].strip()
            if name not in (API_KEY_ENV, CACHE_ENV):
                continue
            value = value.strip().strip('"').strip("'")
            if name and value and name not in os.environ:
                os.environ[name] = value
        return candidate
    return ""


def env_api_key():
    """The key from the environment, after an optional ``.env`` pickup."""

    key = os.environ.get(API_KEY_ENV, "").strip()
    if key:
        return key
    load_dotenv()
    return os.environ.get(API_KEY_ENV, "").strip()


def is_free(model_id):
    """True for a model ID that cannot bill.

    The ``:free`` suffix is the documented marker; ``openrouter/free`` is the
    platform's free-only router and is priced 0/0 in the catalogue, so it is the
    single explicit exception.
    """

    model_id = str(model_id or "").strip()
    return model_id.endswith(":free") or model_id == FREE_ROUTER


def _price_is_zero(value):
    """OpenRouter reports prices as decimal strings; ``"0"`` means free."""

    try:
        return float(value) == 0.0
    except (TypeError, ValueError):
        return False


def free_models_from_payload(payload):
    """Return the free text-output models of a ``GET /api/v1/models`` payload.

    Only entries whose prompt and completion prices are both zero *and* whose
    modality ends in ``->text`` are kept, so audio/music routes and paid models
    can never enter the chain.  Sorted by context length, biggest first.
    """

    items = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        return []
    out = []
    for item in items:
        if not isinstance(item, dict):
            continue
        model_id = str(item.get("id") or "").strip()
        if not is_free(model_id):
            continue
        pricing = item.get("pricing") or {}
        if not isinstance(pricing, dict):
            continue
        if not (_price_is_zero(pricing.get("prompt"))):
            continue
        if not (_price_is_zero(pricing.get("completion"))):
            continue
        architecture = item.get("architecture") or {}
        modality = str(architecture.get("modality") or "") if architecture else ""
        if modality and modality.split("->")[-1] != "text":
            continue
        try:
            context = int(item.get("context_length") or 0)
        except (TypeError, ValueError):
            context = 0
        out.append(FreeModel(model_id, context, "free"))
    out.sort(key=lambda model: (-model.context_length, model.id))
    return out


def cache_path():
    """Where a refreshed chain is stored; never inside the repository."""

    override = os.environ.get(CACHE_ENV, "").strip()
    if override:
        return override
    base = os.environ.get("XDG_CACHE_HOME", "").strip() or os.path.join(
        os.path.expanduser("~"), ".cache"
    )
    return os.path.join(base, "mountfile", "openrouter-free-models.json")


def load_cached(path=None):
    """Read the refreshed chain; a missing or malformed file is ignored."""

    try:
        with open(path or cache_path(), encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    models = data.get("models") if isinstance(data, dict) else data
    if not isinstance(models, list):
        return []
    return [str(model) for model in models if is_free(model)]


def _write_cache(models, path=None):
    target = path or cache_path()
    try:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as handle:
            json.dump({"models": list(models)}, handle, indent=2)
    except OSError:
        return ""
    return target


def _get_json(url, headers=None, timeout=DEFAULT_TIMEOUT):
    request = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}: {exc.reason}"
    except urllib.error.URLError as exc:
        return None, f"Нет соединения: {exc.reason}"
    except Exception as exc:  # pragma: no cover - defensive network boundary
        return None, f"Ошибка запроса: {exc}"
    try:
        return json.loads(raw.decode("utf-8", "replace")), ""
    except ValueError as exc:
        return None, f"Некорректный ответ сервера: {exc}"


def refresh(api_key="", path=None, timeout=DEFAULT_TIMEOUT):
    """Fetch the catalogue and cache the free text models it reports.

    Returns ``{"ok", "models", "path", "error"}``; the catalogue is public, so
    a missing key is fine and the request carries one only if it was given.
    """

    headers = {"Accept": "application/json", "User-Agent": APP_TITLE}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    payload, error = _get_json(MODELS_URL, headers=headers, timeout=timeout)
    if payload is None:
        return {"ok": False, "models": [], "path": "", "error": error}
    models = free_models_from_payload(payload)
    if not models:
        return {
            "ok": False,
            "models": [],
            "path": "",
            "error": "В каталоге не нашлось бесплатных текстовых моделей.",
        }
    ids = [model.id for model in models]
    return {"ok": True, "models": ids, "path": _write_cache(ids, path), "error": ""}


def model_chain(settings=None):
    """Ordered free-only chain for one analysis.

    Order: the model chosen in the settings, then the optional comma-separated
    override, then a refreshed cache, then the curated defaults.  Duplicates and
    anything without ``:free`` are dropped.
    """

    settings = settings or {}
    chain = []
    single = str(settings.get("ai_model") or "").strip()
    if single:
        chain.append(single)
    extra = str(settings.get("ai_openrouter_models") or "")
    chain.extend(part.strip() for part in extra.split(","))
    chain.extend(load_cached())
    chain.extend(DEFAULT_MODELS)
    seen = set()
    ordered = []
    for model in chain:
        if not is_free(model) or model in seen:
            continue
        seen.add(model)
        ordered.append(model)
    return tuple(ordered)


def _post(url, payload, headers=None, timeout=DEFAULT_TIMEOUT):
    """POST JSON and keep the status and ``Retry-After`` for the caller."""

    try:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(url, data=body, method="POST")
        request.add_header("Content-Type", "application/json")
        for key, value in (headers or {}).items():
            request.add_header(key, value)
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            retry_after = response.headers.get("Retry-After", "")
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")[:400]
        except Exception:  # pragma: no cover - defensive
            detail = ""
        return (
            None,
            f"HTTP {exc.code}: {detail or exc.reason}",
            exc.code,
            exc.headers.get("Retry-After", "") if exc.headers else "",
        )
    except urllib.error.URLError as exc:
        return None, f"Нет соединения: {exc.reason}", 0, ""
    except Exception as exc:  # pragma: no cover - defensive
        return None, f"Ошибка запроса: {exc}", 0, ""
    try:
        return json.loads(raw.decode("utf-8", "replace")), "", 200, retry_after
    except ValueError as exc:
        return None, f"Некорректный ответ сервера: {exc}", 200, ""


def _retry_delay(value):
    """Seconds to wait from a ``Retry-After`` header, capped and clamped."""

    try:
        seconds = float(str(value).strip())
    except (TypeError, ValueError):
        return 0.0
    if seconds <= 0:
        return 0.0
    return min(seconds, MAX_BACKOFF)


def _looks_model_missing(error):
    text = (error or "").lower()
    return any(token in text for token in _MODEL_MISSING)


class OpenRouterBackend(AiBackend):
    """OpenRouter ``/chat/completions`` over free models with fallback."""

    name = "openrouter"
    label = "OpenRouter (бесплатные модели)"

    def __init__(
        self,
        api_key="",
        models=None,
        base_url=BASE_URL,
        timeout=DEFAULT_TIMEOUT,
        fallback=True,
        max_attempts=MAX_ATTEMPTS,
        sleeper=time.sleep,
    ):
        self.api_key = api_key or env_api_key()
        self.base_url = (base_url or BASE_URL).rstrip("/")
        self.timeout = timeout
        self.fallback = bool(fallback)
        self.max_attempts = max(1, int(max_attempts))
        self._sleeper = sleeper
        self.models = tuple(models) if models else DEFAULT_MODELS
        self.models = tuple(model for model in self.models if is_free(model))
        self.last_model = ""

    def available(self):
        return bool(self.api_key)

    def _endpoint(self):
        url = self.base_url
        if not url.endswith("/v1"):
            url += "/v1"
        return url + "/chat/completions"

    def _payload(self, model, name, data, prompt, truncated, size, schema):
        body = {
            "model": model,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Ты — инженер-исследователь, разбирающий содержимое "
                        "файлов, дампов и образов дисков. Отвечай по-русски, "
                        "кратко и по делу: сначала что это за данные, затем "
                        "структура, затем что подозрительно или интересно. "
                        "Не выдумывай факты, которых нет в переданных данных."
                    ),
                },
                {
                    "role": "user",
                    "content": build_prompt(name, data, prompt, truncated, size),
                },
            ],
        }
        if schema:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "mountfile",
                    "schema": schema,
                    "strict": False,
                },
            }
        return body

    def _ask(self, model, payload):
        """One request; retries once without ``json_schema`` when rejected."""

        headers = {
            "Authorization": "Bearer " + self.api_key,
            "HTTP-Referer": APP_URL,
            "X-Title": APP_TITLE,
        }
        body, error, status, retry_after = _post(
            self._endpoint(), payload, headers=headers, timeout=self.timeout
        )
        if body is None and "response_format" in payload and _format_unsupported(error):
            payload = dict(payload)
            payload["response_format"] = {"type": "json_object"}
            body, error, status, retry_after = _post(
                self._endpoint(), payload, headers=headers, timeout=self.timeout
            )
        return body, error, status, retry_after

    def analyze(self, name, data, prompt=None, truncated=False, size=None, schema=None):
        size = len(data or b"") if size is None else size
        if not self.available():
            return AiResult(
                ok=False,
                backend=self.name,
                model="",
                error=(
                    "Нет ключа OpenRouter: задайте OPENROUTER_API_KEY или "
                    "поле «ключ API» в настройках."
                ),
                bytes_read=size,
                truncated=truncated,
            )
        transport_error = _api_key_transport_error(self.base_url)
        if transport_error:
            return AiResult(
                ok=False,
                backend=self.name,
                model="",
                error=transport_error,
                bytes_read=size,
                truncated=truncated,
            )
        if not self.models:
            return AiResult(
                ok=False,
                backend=self.name,
                model="",
                error=(
                    "Список бесплатных моделей пуст: обновите его командой "
                    "python -m mountfile.ai.openrouter --refresh."
                ),
                bytes_read=size,
                truncated=truncated,
            )
        limit = self.max_attempts if self.fallback else 1
        tried = []
        last_error = ""
        for index, model in enumerate(self.models[:limit]):
            payload = self._payload(model, name, data, prompt, truncated, size, schema)
            body, error, status, retry_after = self._ask(model, payload)
            if body is not None:
                text = ""
                try:
                    text = body["choices"][0]["message"]["content"].strip()
                except Exception:
                    text = ""
                if text:
                    self.last_model = model
                    return AiResult(
                        ok=True,
                        backend=self.name,
                        model=model,
                        text=text,
                        bytes_read=size,
                        truncated=truncated,
                    )
                error = "Сервер вернул ответ без текста."
            tried.append(model)
            last_error = (error or "").replace(self.api_key, "[REDACTED]")
            more = index + 1 < min(limit, len(self.models))
            if not more or not self.fallback:
                break
            if status not in RETRYABLE_STATUS and not _looks_model_missing(last_error):
                break
            delay = _retry_delay(retry_after)
            if delay:
                self._sleeper(delay)
        message = "Все бесплатные модели не ответили ({}): {}".format(
            ", ".join(tried), last_error or "нет ответа"
        )
        return AiResult(
            ok=False,
            backend=self.name,
            model=tried[-1] if tried else "",
            error=message,
            bytes_read=size,
            truncated=truncated,
        )


def _main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m mountfile.ai.openrouter",
        description="Бесплатные модели OpenRouter для Mount File.",
    )
    parser.add_argument("--list", action="store_true", help="показать цепочку")
    parser.add_argument(
        "--refresh", action="store_true", help="перечитать каталог OpenRouter"
    )
    parser.add_argument("--json", action="store_true", help="вывод в JSON")
    args = parser.parse_args(argv)
    if args.refresh:
        result = refresh(api_key=os.environ.get(API_KEY_ENV, ""))
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        elif result["ok"]:
            print(f"Обновлено: {len(result['models'])} моделей -> {result['path']}")
        else:
            print(f"Ошибка: {result['error']}", file=sys.stderr)
        return 0 if result["ok"] else 1
    if True:
        chain = model_chain()
        if args.json:
            print(json.dumps({"models": list(chain)}, ensure_ascii=False, indent=2))
        else:
            for position, model in enumerate(chain, 1):
                print(f"{position:2d}. {model}")
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(_main())
