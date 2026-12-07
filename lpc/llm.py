"""
lpc/llm.py - the Copilot's connection to a language model (Phase 3).

Three providers, chosen in policy.toml [copilot] provider = "...":
  * "ollama"       a model on THIS machine (127.0.0.1). Nothing leaves the laptop.
  * "anthropic"    Claude through the Anthropic API. The finding text (names, evidence) is sent
                   to Anthropic; object IDs never are. The key is read from .env only.
                   This is the production design.
  * "claude_code"  Claude through the Claude Code CLI, signed in with a Claude subscription
                   (no API key). For cheap testing. Same data leaves the machine as with the API.
                   Claude Code is an agent, so it is locked down: no tools, no MCP servers,
                   no slash commands, no saved session, run from an empty temporary folder,
                   and started without any secret from the environment.

Design rules:
  * Allowlisted endpoints only. Ollama must be 127.0.0.1/localhost; Anthropic must be exactly
    https://api.anthropic.com. Anything else is refused, so a typo or a tampered policy file
    can't send findings somewhere else.
  * Structured output. The model must answer with one JSON object matching a schema
    (Ollama: "format"; Claude: a forced tool call).
  * Deterministic as possible: temperature 0.

This module only sends text and gets text back. It has no access to Microsoft Graph or the
tenant, and never prints the API key.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from urllib.parse import urlparse

import requests
from dotenv import load_dotenv

LOCAL_HOSTS = {"127.0.0.1", "localhost"}
ANTHROPIC_URL = "https://api.anthropic.com"
ANTHROPIC_VERSION = "2023-06-01"


class LLMError(Exception):
    """The model could not be reached, or did not answer in the required format."""


class LocalLLM:
    """A model served by Ollama on this machine."""

    provider = "ollama"
    leaves_machine = False
    destination = "nowhere: everything stays on this machine"

    def __init__(self, endpoint: str, model: str, timeout: int = 120):
        host = urlparse(endpoint).hostname
        if host not in LOCAL_HOSTS:
            raise LLMError(
                f"Refusing endpoint '{endpoint}': Ollama must run on this machine "
                f"({', '.join(sorted(LOCAL_HOSTS))})."
            )
        self.endpoint = endpoint.rstrip("/")
        self.model = model
        self.timeout = timeout

    def check(self) -> None:
        """Fail early with a clear message if Ollama isn't running or the model isn't pulled."""
        try:
            r = requests.get(f"{self.endpoint}/api/tags", timeout=10)
            r.raise_for_status()
        except requests.RequestException as e:
            raise LLMError(f"Can't reach Ollama at {self.endpoint}. Is it running? ({e.__class__.__name__})")
        names = {m.get("name", "") for m in r.json().get("models", [])}
        if self.model not in names and f"{self.model}:latest" not in names:
            raise LLMError(f"Model '{self.model}' isn't pulled. Run:  ollama pull {self.model}")

    def generate_json(self, system: str, prompt: str, schema: dict, options: dict | None = None) -> dict:
        """Ask the model for one JSON object that matches `schema`. Returns the parsed object."""
        body = {
            "model": self.model,
            "system": system,
            "prompt": prompt,
            "format": schema,           # Ollama structured outputs: answer must fit this schema
            "stream": False,
            "options": {"temperature": 0, **(options or {})},
        }
        try:
            r = requests.post(f"{self.endpoint}/api/generate", json=body, timeout=self.timeout)
            r.raise_for_status()
        except requests.RequestException as e:
            raise LLMError(f"Model request failed ({e.__class__.__name__})")
        text = r.json().get("response", "")
        try:
            out = json.loads(text)
        except json.JSONDecodeError:
            raise LLMError("Model answer was not valid JSON")
        if not isinstance(out, dict):
            raise LLMError("Model answer was not a JSON object")
        return out


class ClaudeLLM:
    """Claude through the Anthropic Messages API, called with plain HTTPS (no extra library)."""

    provider = "anthropic"
    leaves_machine = True
    destination = "the Anthropic API"

    def __init__(self, endpoint: str, model: str, key_env: str, timeout: int = 120, max_tokens: int = 1200):
        if endpoint.rstrip("/") != ANTHROPIC_URL:
            raise LLMError(f"Refusing endpoint '{endpoint}': the only allowed API address is {ANTHROPIC_URL}.")
        load_dotenv()
        self._key = os.getenv(key_env, "").strip()
        self.key_env = key_env
        self.endpoint = ANTHROPIC_URL
        self.model = model
        self.timeout = timeout
        self.max_tokens = max_tokens

    def _headers(self) -> dict:
        return {"x-api-key": self._key, "anthropic-version": ANTHROPIC_VERSION, "content-type": "application/json"}

    def check(self) -> None:
        if not self._key or self._key.lower().startswith("your"):
            raise LLMError(f"{self.key_env} is empty in .env. Add your Anthropic API key there (never in code).")
        try:
            r = requests.get(f"{self.endpoint}/v1/models/{self.model}", headers=self._headers(), timeout=20)
        except requests.RequestException as e:
            raise LLMError(f"Can't reach {self.endpoint} ({e.__class__.__name__})")
        if r.status_code == 401:
            raise LLMError(f"The Anthropic API rejected the key in {self.key_env} (401). Check it in .env.")
        if r.status_code == 404:
            raise LLMError(f"Model '{self.model}' was not found for this key (404).")
        if r.status_code >= 400:
            raise LLMError(f"Anthropic API check failed with HTTP {r.status_code}.")

    def generate_json(self, system: str, prompt: str, schema: dict, options: dict | None = None) -> dict:
        """Force Claude to answer through one tool whose input schema is `schema`."""
        body = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": 0,
            "system": system,
            "messages": [{"role": "user", "content": prompt}],
            "tools": [{"name": "submit_review", "description": "Submit the finding review.",
                       "input_schema": schema}],
            "tool_choice": {"type": "tool", "name": "submit_review"},
        }
        try:
            r = requests.post(f"{self.endpoint}/v1/messages", headers=self._headers(), json=body,
                              timeout=self.timeout)
        except requests.RequestException as e:
            raise LLMError(f"Model request failed ({e.__class__.__name__})")
        if r.status_code >= 400:
            try:
                msg = r.json().get("error", {}).get("message", "")[:160]
            except ValueError:
                msg = ""
            raise LLMError(f"Anthropic API returned HTTP {r.status_code}: {msg}")
        for block in r.json().get("content", []):
            if block.get("type") == "tool_use" and isinstance(block.get("input"), dict):
                return block["input"]
        raise LLMError("Model answer had no structured review")

# Environment variables Claude Code must NOT inherit. An API key would make it bill the API
# instead of using the subscription; the rest are this project's secrets.
_STRIP_ENV_WORDS = ("KEY", "SECRET", "TOKEN", "PASSWORD", "TENANT", "CLIENT_ID", "OBJECT_IDS")


class ClaudeCodeLLM:
    """Claude through the Claude Code CLI in print mode, using the signed-in Claude subscription."""

    provider = "claude_code"
    leaves_machine = True
    destination = "Anthropic, through Claude Code (your Claude subscription)"

    def __init__(self, model: str, timeout: int = 300, max_turns: int = 3):
        self.model = model
        self.timeout = timeout
        self.max_turns = max_turns
        self.exe = shutil.which("claude")

    def _env(self) -> dict:
        """A copy of the environment with every secret-looking variable removed."""
        return {k: v for k, v in os.environ.items()
                if not any(w in k.upper() for w in _STRIP_ENV_WORDS)}

    def _run(self, args: list[str], stdin: str) -> dict:
        # An empty folder that is deleted afterwards: Claude Code can't see this project or .env.
        with tempfile.TemporaryDirectory(prefix="lpc-cc-") as workdir:
            cmd = [self.exe, "-p",
                   "--output-format", "json",
                   "--model", self.model,
                   "--tools", "",                      # no built-in tools: can't read files or run commands
                   "--disallowedTools", "mcp__*",       # and no MCP tools
                   "--strict-mcp-config",              # ignore any MCP servers configured elsewhere
                   "--disable-slash-commands",         # no skills or commands
                   "--no-session-persistence",         # nothing saved to disk
                   "--max-turns", str(self.max_turns),
                   *args]
            try:
                r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, encoding="utf-8",
                                   cwd=workdir, env=self._env(), timeout=self.timeout)
            except subprocess.TimeoutExpired:
                raise LLMError(f"Claude Code did not answer within {self.timeout} s")
        try:
            out = json.loads(r.stdout or "{}")
        except json.JSONDecodeError:
            out = {}
        if r.returncode != 0 or out.get("is_error"):
            detail = (out.get("result") or r.stderr or r.stdout or "").strip().splitlines()
            detail = detail[0][:200] if detail else f"exit code {r.returncode}"
            if any(w in detail.lower() for w in ("log in", "login", "/login", "auth", "api key")):
                raise LLMError("Claude Code isn't signed in. Run  claude  once in PowerShell, "
                               "sign in with your Claude account, then type /exit.  (" + detail + ")")
            raise LLMError(f"Claude Code failed: {detail}")
        return out

    def check(self) -> None:
        if not self.exe:
            raise LLMError("Claude Code isn't installed (no 'claude' command found). "
                           "Install it, open a NEW PowerShell window, and run  claude --version")
        out = self._run(["--max-turns", "1"], "Reply with the single word OK.")
        if "ok" not in str(out.get("result", "")).lower():
            raise LLMError("Claude Code answered, but not as expected. Run  claude  once to check it works.")

    def generate_json(self, system: str, prompt: str, schema: dict, options: dict | None = None) -> dict:
        """--json-schema makes Claude Code return a validated object in 'structured_output'."""
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
            f.write(system)
            sys_file = f.name
        try:
            out = self._run(["--system-prompt-file", sys_file,
                             "--json-schema", json.dumps(schema, separators=(",", ":"))], prompt)
        finally:
            os.unlink(sys_file)
        ans = out.get("structured_output")
        if isinstance(ans, dict):
            return ans
        text = str(out.get("result", "")).strip()        # fallback: a JSON object in the text answer
        if text.startswith("```"):
            text = text.strip("`").removeprefix("json").strip()
        try:
            ans = json.loads(text)
        except json.JSONDecodeError:
            raise LLMError("Claude Code's answer was not valid JSON")
        if not isinstance(ans, dict):
            raise LLMError("Claude Code's answer was not a JSON object")
        return ans


def make_llm(cfg: dict):
    """Build the provider named in policy.toml [copilot]."""
    provider = cfg.get("provider", "ollama")
    timeout = cfg.get("timeout_seconds", 120)
    if provider == "ollama":
        o = cfg["ollama"]
        return LocalLLM(o["endpoint"], o["model"], timeout)
    if provider == "anthropic":
        a = cfg["anthropic"]
        return ClaudeLLM(a["endpoint"], a["model"], a["key_env"], timeout, a.get("max_tokens", 1200))
    if provider == "claude_code":
        c = cfg["claude_code"]
        return ClaudeCodeLLM(c["model"], timeout, c.get("max_turns", 3))
    raise LLMError(f"Unknown provider '{provider}' in policy.toml (use 'ollama', 'anthropic' or 'claude_code').")
