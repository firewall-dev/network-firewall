"""Policy input abstraction and local-time schedule evaluation for KIRA gateways.

New gateway code reads policy through a ``PolicySource`` instead of importing
SQLite or the dashboard server.  Sources return raw rule records (including
schedule fields); the gateway evaluates schedules locally with the host's local
clock and produces collapsed IPv4 allow/block network lists.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, time
import errno
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import time as time_module
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
MAX_POLICY_BYTES = 8 * 1024 * 1024
DEFAULT_POLICY_RETRIES = 2
MAX_POLICY_BACKOFF_SECONDS = 2.0
POLICY_NETWORK_ERRNOS = {errno.ECONNREFUSED, errno.ECONNRESET, errno.EHOSTUNREACH,
                         errno.ENETUNREACH, errno.ETIMEDOUT, errno.EPIPE}


@dataclass(frozen=True)
class PolicyRule:
    rule_type: str
    target: str
    action: str
    schedule_enabled: bool = False
    schedule_days: tuple = ()
    start_time: str = ""
    end_time: str = ""


@dataclass(frozen=True)
class PolicySnapshot:
    rules: tuple = ()
    devices: tuple = ()


class PolicySource(ABC):
    """Interface between enforcement backends and wherever policy lives."""

    @abstractmethod
    def fetch(self):
        """Return a PolicySnapshot containing raw rules and optional devices."""


def _as_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("", "0", "false", "no", "off"):
            return False
        if lowered in ("1", "true", "yes", "on"):
            return True
    raise ValueError("schedule_enabled must be a boolean")


def normalize_rule(item):
    """Normalize a rule mapping into a PolicyRule with validated fields."""
    if not isinstance(item, dict):
        raise ValueError("Each policy rule must be a JSON object")
    rule_type = str(item.get("rule_type", "domain") or "domain").strip().lower()
    target = item.get("target")
    action = item.get("action")
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Policy rule target is required")
    if action not in ("allow", "block"):
        raise ValueError("Policy rule action must be allow or block")
    enabled = _as_bool(item.get("schedule_enabled", False))
    days_value = item.get("schedule_days", ())
    if isinstance(days_value, str):
        days = tuple(day.strip().lower() for day in days_value.split(",") if day.strip())
    elif isinstance(days_value, (list, tuple)):
        if any(not isinstance(day, str) for day in days_value):
            raise ValueError("schedule_days entries must be strings")
        days = tuple(day.strip().lower() for day in days_value if day.strip())
    else:
        raise ValueError("schedule_days must be a list or comma-separated string")
    if enabled:
        if not days or any(day not in DAYS for day in days) or len(set(days)) != len(days):
            raise ValueError("Scheduled policy rules need unique valid weekday names")
    start = item.get("start_time", "") or ""
    end = item.get("end_time", "") or ""
    if enabled:
        try:
            start_time = time.fromisoformat(str(start))
            end_time = time.fromisoformat(str(end))
        except ValueError as error:
            raise ValueError("Scheduled policy rules need valid start_time and end_time") from error
        if start_time == end_time:
            raise ValueError("Scheduled policy rule start_time and end_time must differ")
    return PolicyRule(
        rule_type=rule_type,
        target=target.strip(),
        action=action,
        schedule_enabled=enabled,
        schedule_days=days,
        start_time=str(start),
        end_time=str(end),
    )


def snapshot_from_payload(payload):
    """Validate JSON policy payloads used by file/HTTP sources."""
    if isinstance(payload, list):
        rules_data, devices_data = payload, []
    elif isinstance(payload, dict):
        rules_data = payload.get("rules", [])
        devices_data = payload.get("devices", []) or []
    else:
        raise ValueError("Policy source must return a JSON object or list of rules")
    if not isinstance(rules_data, list):
        raise ValueError("Policy source 'rules' must be a list")
    if not isinstance(devices_data, list) or any(not isinstance(device, dict) for device in devices_data):
        raise ValueError("Policy source 'devices' must be a list of objects")
    rules = tuple(normalize_rule(item) for item in rules_data)
    return PolicySnapshot(rules=rules, devices=tuple(dict(device) for device in devices_data))


def schedule_is_active(rule, now):
    """Evaluate a rule's local-time schedule, including overnight windows."""
    if not rule.schedule_enabled:
        return True
    current = now.timetz().replace(tzinfo=None)
    start = time.fromisoformat(rule.start_time)
    end = time.fromisoformat(rule.end_time)
    days = set(rule.schedule_days)
    today = DAYS[now.weekday()]
    previous = DAYS[(now.weekday() - 1) % 7]
    if start < end:
        return today in days and start <= current < end
    if current >= start:
        return today in days
    return current < end and previous in days


def active_policies_from_snapshot(snapshot, now=None):
    """Return collapsed active IPv4 allow/block networks for ``now``."""
    policies = {"allow": [], "block": []}
    now = now or datetime.now()
    for rule in snapshot.rules:
        if rule.rule_type != "ip":
            continue
        if not schedule_is_active(rule, now):
            continue
        try:
            network = ipaddress.ip_network(rule.target, strict=False)
        except ValueError as error:
            raise ValueError(f"Invalid IP policy target: {rule.target!r}") from error
        if network.version == 4:
            policies[rule.action].append(network)
    for action in policies:
        policies[action] = list(ipaddress.collapse_addresses(policies[action]))
    return policies


def coerce_policy_rule(item):
    """Accept PolicyRule, normalized rule dict, or server.normalize_rule tuple."""
    if isinstance(item, PolicyRule):
        return item
    if isinstance(item, dict):
        return normalize_rule(item)
    if isinstance(item, (tuple, list)):
        if len(item) == 8:
            rule_type, target, action, _note, enabled, days, start, end = item
        elif len(item) == 7:
            rule_type, target, action, enabled, days, start, end = item
        elif len(item) == 6:
            target, action, enabled, days, start, end = item
            rule_type = "ip"
        else:
            raise ValueError("Normalized policy rule tuples must have 6, 7, or 8 fields")
        return normalize_rule({
            "rule_type": rule_type,
            "target": target,
            "action": action,
            "schedule_enabled": enabled,
            "schedule_days": days if days is not None else "",
            "start_time": start or "",
            "end_time": end or "",
        })
    raise ValueError("Each policy rule must be a PolicyRule, object, or tuple")


def active_policies_from_rules(rules, now=None):
    """Evaluate a list of normalized rules and a timestamp into a policy set."""
    if isinstance(rules, PolicySnapshot):
        normalized = rules.rules
    elif isinstance(rules, dict) and "rules" in rules:
        normalized = snapshot_from_payload(rules).rules
    else:
        normalized = tuple(coerce_policy_rule(rule) for rule in (rules or ()))
    return active_policies_from_snapshot(PolicySnapshot(rules=normalized), now)


def validate_api_url(value, label="url", allow_http_loopback=True):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be an absolute URL")
    url = value.strip().rstrip("/")
    parsed = urlparse(url)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment):
        raise ValueError(f"{label} must be an http(s) URL without credentials, query, or fragment")
    if parsed.scheme != "https":
        loopback = parsed.hostname in ("localhost", "127.0.0.1", "::1")
        if not allow_http_loopback or not loopback:
            raise ValueError(f"{label} must use HTTPS unless it points to localhost")
    return url


def resolve_secret(section, field, env_default=None):
    """Read a secret from inline config, an env var name, or a file path.

    Returning the value only to the caller keeps credentials on the agent host
    and out of logs, status files, and plan output.
    """
    if not isinstance(section, dict):
        raise ValueError("Credential section must be a JSON object")
    inline = section.get(field)
    env_name = section.get(f"{field}_env")
    file_name = section.get(f"{field}_file")
    if inline is not None and env_name is not None:
        raise ValueError(f"Configure only one of {field} and {field}_env")
    if inline is not None and file_name is not None:
        raise ValueError(f"Configure only one of {field} and {field}_file")
    if env_name is not None and file_name is not None:
        raise ValueError(f"Configure only one of {field}_env and {field}_file")
    value = None
    source = None
    if inline is not None:
        if not isinstance(inline, str):
            raise ValueError(f"{field} must be a string")
        value, source = inline, field
    elif env_name is not None:
        if not isinstance(env_name, str) or not env_name.strip():
            raise ValueError(f"{field}_env must name an environment variable")
        value, source = os.environ.get(env_name), f"environment variable {env_name}"
    elif file_name is not None:
        if not isinstance(file_name, str) or not Path(file_name).is_absolute():
            raise ValueError(f"{field}_file must be an absolute path")
        try:
            value = Path(file_name).read_text(encoding="utf-8")
            source = f"file {file_name}"
        except OSError as error:
            raise ValueError(f"Could not read {field}_file: {error}") from error
    elif env_default:
        value, source = os.environ.get(env_default), f"environment variable {env_default}"
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} is not configured ({source or env_default or field})")
    return value.strip()


def _ssl_context(verify_tls=True, ca_file=None):
    if not verify_tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context(cafile=str(ca_file) if ca_file else None)


class JsonFilePolicySource(PolicySource):
    """Read policy from a JSON export/file on the agent host."""

    def __init__(self, path):
        path = Path(path)
        if not path.is_absolute():
            raise ValueError("JSON policy path must be absolute")
        self.path = path

    def fetch(self):
        try:
            if self.path.stat().st_size > MAX_POLICY_BYTES:
                raise ValueError("Policy file is too large")
            with self.path.open(encoding="utf-8") as source:
                payload = json.load(source)
        except OSError as error:
            raise RuntimeError(f"Could not read policy file: {error}") from error
        except json.JSONDecodeError as error:
            raise ValueError("Policy file contains invalid JSON") from error
        return snapshot_from_payload(payload)


class HttpPolicySource(PolicySource):
    """Read policy JSON from the dashboard/API service over HTTP(S)."""

    def __init__(self, url, token=None, timeout=15, verify_tls=True, ca_file=None,
                 retries=DEFAULT_POLICY_RETRIES, retry_backoff=0.25, sleeper=None):
        self.url = validate_api_url(url, "policy_source.url")
        self.token = token
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.ca_file = ca_file
        if isinstance(retries, bool) or not isinstance(retries, int) or not 0 <= retries <= 5:
            raise ValueError("policy_source.retries must be an integer between 0 and 5")
        if isinstance(retry_backoff, bool) or not isinstance(retry_backoff, (int, float)) or retry_backoff < 0:
            raise ValueError("policy_source.retry_backoff must be a non-negative number")
        self.retries = retries
        self.retry_backoff = float(retry_backoff)
        self.sleeper = sleeper or time_module.sleep

    def fetch(self):
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = Request(self.url, headers=headers, method="GET")
        raw = None
        for attempt in range(self.retries + 1):
            try:
                with urlopen(request, timeout=self.timeout, context=_ssl_context(self.verify_tls, self.ca_file)) as response:
                    raw = response.read(MAX_POLICY_BYTES + 1)
                break
            except HTTPError as error:
                if 500 <= error.code <= 599 and attempt < self.retries:
                    self.sleeper(min(self.retry_backoff * (2 ** attempt), MAX_POLICY_BACKOFF_SECONDS))
                    continue
                raise RuntimeError(f"Policy API returned HTTP {error.code}") from error
            except (URLError, TimeoutError, OSError) as error:
                cause = error.reason if isinstance(error, URLError) else error
                retryable = isinstance(cause, (ConnectionError, TimeoutError, socket.gaierror)) or (
                    isinstance(cause, OSError) and cause.errno in NETWORK_ERRNOS
                )
                if retryable and attempt < self.retries:
                    self.sleeper(min(self.retry_backoff * (2 ** attempt), MAX_POLICY_BACKOFF_SECONDS))
                    continue
                raise RuntimeError("Could not reach policy API") from error
        if len(raw) > MAX_POLICY_BYTES:
            raise ValueError("Policy API response is too large")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("Policy API returned invalid JSON") from error
        return snapshot_from_payload(payload)


def build_policy_source(spec):
    """Build a non-SQLite policy source from a validated config mapping."""
    if not isinstance(spec, dict):
        raise ValueError("policy_source must be a JSON object")
    kind = spec.get("type")
    if kind == "json":
        path = spec.get("path")
        if not isinstance(path, str) or not Path(path).is_absolute():
            raise ValueError("policy_source.path must be an absolute path")
        return JsonFilePolicySource(Path(path))
    if kind == "http":
        token = None
        if any(key in spec for key in ("bearer_token", "bearer_token_env", "bearer_token_file")):
            token = resolve_secret(spec, "bearer_token")
        timeout = spec.get("timeout", 15)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("policy_source.timeout must be a positive number")
        verify_tls = spec.get("verify_tls", True)
        if not isinstance(verify_tls, bool):
            raise ValueError("policy_source.verify_tls must be a boolean")
        ca_file = spec.get("ca_file")
        if ca_file is not None and (not isinstance(ca_file, str) or not Path(ca_file).is_absolute()):
            raise ValueError("policy_source.ca_file must be an absolute path")
        return HttpPolicySource(
            spec.get("url"),
            token=token,
            timeout=timeout,
            verify_tls=verify_tls,
            ca_file=ca_file,
            retries=spec.get("retries", DEFAULT_POLICY_RETRIES),
            retry_backoff=spec.get("retry_backoff", 0.25),
        )
    if kind == "sqlite":
        from sqlite_policy import SqlitePolicySource
        path = spec.get("path") or spec.get("database_path")
        if not isinstance(path, str) or not Path(path).is_absolute():
            raise ValueError("policy_source.path must be an absolute path")
        return SqlitePolicySource(Path(path))
    raise ValueError("policy_source.type must be http, json, or sqlite")


def validate_policy_source_spec(spec):
    if not isinstance(spec, dict):
        raise ValueError("policy_source must be a JSON object")
    kind = spec.get("type")
    if kind == "json":
        path = spec.get("path")
        if not isinstance(path, str) or not Path(path).is_absolute():
            raise ValueError("policy_source.path must be an absolute path")
        return {"type": "json", "path": path}
    if kind == "http":
        url = validate_api_url(spec.get("url"), "policy_source.url")
        cleaned = {"type": "http", "url": url}
        for field in ("bearer_token", "bearer_token_env", "bearer_token_file"):
            if field in spec:
                cleaned[field] = spec[field]
        if any(field in spec for field in ("bearer_token", "bearer_token_env", "bearer_token_file")):
            # Validate reference shape without reading the secret yet.
            if sum(field in spec for field in ("bearer_token", "bearer_token_env", "bearer_token_file")) > 1:
                raise ValueError("Configure only one bearer token source")
            if "bearer_token" in spec and not isinstance(spec["bearer_token"], str):
                raise ValueError("policy_source.bearer_token must be a string")
            if "bearer_token_env" in spec and (not isinstance(spec["bearer_token_env"], str) or not spec["bearer_token_env"].strip()):
                raise ValueError("policy_source.bearer_token_env must be an environment variable name")
            if "bearer_token_file" in spec and (not isinstance(spec["bearer_token_file"], str) or not Path(spec["bearer_token_file"]).is_absolute()):
                raise ValueError("policy_source.bearer_token_file must be an absolute path")
        timeout = spec.get("timeout", 15)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("policy_source.timeout must be a positive number")
        cleaned["timeout"] = timeout
        retries = spec.get("retries", DEFAULT_POLICY_RETRIES)
        if isinstance(retries, bool) or not isinstance(retries, int) or not 0 <= retries <= 5:
            raise ValueError("policy_source.retries must be an integer between 0 and 5")
        retry_backoff = spec.get("retry_backoff", 0.25)
        if isinstance(retry_backoff, bool) or not isinstance(retry_backoff, (int, float)) or retry_backoff < 0:
            raise ValueError("policy_source.retry_backoff must be a non-negative number")
        cleaned["retries"] = retries
        cleaned["retry_backoff"] = float(retry_backoff)
        verify_tls = spec.get("verify_tls", True)
        if not isinstance(verify_tls, bool):
            raise ValueError("policy_source.verify_tls must be a boolean")
        cleaned["verify_tls"] = verify_tls
        if "ca_file" in spec:
            if not isinstance(spec["ca_file"], str) or not Path(spec["ca_file"]).is_absolute():
                raise ValueError("policy_source.ca_file must be an absolute path")
            cleaned["ca_file"] = spec["ca_file"]
        return cleaned
    if kind == "sqlite":
        path = spec.get("path") or spec.get("database_path")
        if not isinstance(path, str) or not Path(path).is_absolute():
            raise ValueError("policy_source.path must be an absolute path")
        return {"type": "sqlite", "path": path}
    raise ValueError("policy_source.type must be http, json, or sqlite")
