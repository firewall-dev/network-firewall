"""Small stdlib OPNsense REST client.

Endpoint paths were checked against the official OPNsense Community Edition
26.7 API reference (the current CE documentation when this client was added).
Firewall alias/filter, Routes gateway status, Interfaces overview, Dnsmasq
leases, and Kea leases are documented there. The optional ``dhcpv4`` lease
backend targets the legacy ISC DHCP plugin. API availability can differ by
installed plugins and release; this module does not probe or mutate settings
to discover them. API credentials are sent as HTTP Basic authentication.
"""
import base64
import errno
import json
import os
import socket
import ssl
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, urlopen

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
DEFAULT_TIMEOUT = 15
DEFAULT_RETRIES = 2
MAX_BACKOFF_SECONDS = 2.0
NETWORK_ERRNOS = {errno.ECONNREFUSED, errno.ECONNRESET, errno.EHOSTUNREACH,
                  errno.ENETUNREACH, errno.ETIMEDOUT, errno.EPIPE}


class OPNsenseAPIError(RuntimeError):
    """Base class for HTTP, transport, and API-level errors."""


class AuthenticationError(OPNsenseAPIError):
    """The API rejected the supplied key/secret or privileges."""


class NotFoundError(OPNsenseAPIError):
    """The requested OPNsense resource does not exist."""


class ValidationError(OPNsenseAPIError, ValueError):
    """OPNsense rejected a request because its fields failed validation."""


class UnreachableError(OPNsenseAPIError):
    """The API could not be reached after the configured retry attempts."""


class APIResponseError(OPNsenseAPIError):
    """A non-retriable HTTP or malformed-response error."""


def _credential(config, name):
    direct = config.get(name)
    env_name = config.get(f"{name}_env")
    file_name = config.get(f"{name}_file")
    if sum(value is not None for value in (direct, env_name, file_name)) > 1:
        raise ValueError(f"Configure only one source for {name}")
    if direct is not None:
        value = direct
    elif env_name is not None:
        if not isinstance(env_name, str) or not env_name.strip():
            raise ValueError(f"{name}_env must name an environment variable")
        value = os.environ.get(env_name)
    elif file_name is not None:
        if not isinstance(file_name, str) or not os.path.isabs(file_name):
            raise ValueError(f"{name}_file must be an absolute path")
        try:
            with open(file_name, encoding="utf-8") as source:
                value = source.read()
        except OSError as error:
            raise ValueError(f"Could not read {name}_file: {error}") from error
    else:
        value = None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"OPNsense {name} is not configured")
    return value.strip()


def _error_detail(body):
    if not body:
        return "request failed"
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return body.decode("utf-8", "replace").strip()[:300] or "request failed"
    if isinstance(payload, dict):
        for key in ("errorMessage", "error", "message", "status"):
            value = payload.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()[:300]
        if payload.get("validations"):
            return json.dumps(payload["validations"], sort_keys=True)[:300]
    return json.dumps(payload, ensure_ascii=False)[:300]


class OPNsenseClient:
    """HTTP client for documented OPNsense REST endpoints.

    ``config`` may be the full gateway config containing an ``opnsense``
    section, or that section directly. TLS certificate and hostname
    verification stay enabled by default; set an explicit CA bundle to trust
    a private CA. Disabling verification requires explicitly passing
    ``verify_tls=False`` (or setting it in config) and is discouraged.

    Retries are limited to connection failures and HTTP 5xx responses. 4xx
    responses, including auth, not-found, and validation failures, are never
    retried. There are ``retries + 1`` total attempts.
    """

    def __init__(self, config, api_key=None, api_secret=None, *, timeout=DEFAULT_TIMEOUT,
                 verify_tls=True, ca_bundle=None, retries=DEFAULT_RETRIES,
                 backoff=0.25, opener=None, sleeper=None):
        if isinstance(config, dict):
            section = config.get("opnsense", config)
            if not isinstance(section, dict):
                raise ValueError("opnsense config must be an object")
            base_url = section.get("base_url", section.get("url"))
            if api_key is None:
                api_key = _credential(section, "api_key")
            if api_secret is None:
                api_secret = _credential(section, "api_secret")
            timeout = section.get("timeout", timeout)
            verify_tls = section.get("verify_tls", verify_tls)
            ca_bundle = section.get("ca_bundle", section.get("ca_file", ca_bundle))
            retries = section.get("retries", retries)
            backoff = section.get("retry_backoff", backoff)
        else:
            base_url = config
        if not isinstance(base_url, str) or not base_url.strip():
            raise ValueError("OPNsense base URL is required")
        self.base_url = base_url.strip().rstrip("/")
        parsed_url = urlsplit(self.base_url)
        if not parsed_url.hostname or parsed_url.username or parsed_url.password or parsed_url.query or parsed_url.fragment:
            raise ValueError("OPNsense base URL must not contain credentials, query, or fragment")
        if parsed_url.scheme not in ("https", "http"):
            raise ValueError("OPNsense base URL must use HTTP or HTTPS")
        try:
            parsed_url.port
        except ValueError as error:
            raise ValueError("OPNsense base URL contains an invalid port") from error
        if parsed_url.scheme == "http" and parsed_url.hostname not in ("localhost", "127.0.0.1", "::1"):
            raise ValueError("OPNsense API must use HTTPS except for localhost")
        if not isinstance(api_key, str) or not api_key.strip() or not isinstance(api_secret, str) or not api_secret.strip():
            raise ValueError("OPNsense API key and secret are required")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("timeout must be a positive number")
        if isinstance(retries, bool) or not isinstance(retries, int) or not 0 <= retries <= 5:
            raise ValueError("retries must be an integer between 0 and 5")
        if isinstance(backoff, bool) or not isinstance(backoff, (int, float)) or backoff < 0:
            raise ValueError("retry_backoff must be a non-negative number")
        if not isinstance(verify_tls, bool):
            raise ValueError("verify_tls must be a boolean")
        if ca_bundle is not None and (not isinstance(ca_bundle, str) or not os.path.isabs(ca_bundle)):
            raise ValueError("ca_bundle must be an absolute file path")
        self._auth = base64.b64encode(f"{api_key.strip()}:{api_secret.strip()}".encode()).decode("ascii")
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.ca_bundle = ca_bundle
        self.retries = retries
        self.backoff = float(backoff)
        self._opener = opener
        self._sleep = sleeper or time.sleep
        self._ssl_context = ssl.create_default_context(cafile=ca_bundle) if verify_tls else self._insecure_context()

    @staticmethod
    def _insecure_context():
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context

    def __repr__(self):
        return f"OPNsenseClient(base_url={self.base_url!r}, verify_tls={self.verify_tls!r})"

    @staticmethod
    def _path_id(value):
        if not isinstance(value, (str, int)) or isinstance(value, bool) or not str(value).strip():
            raise ValueError("resource id must be a non-empty string or integer")
        return quote(str(value), safe="")

    @staticmethod
    def _check_payload(payload, path):
        if not isinstance(payload, dict):
            return
        result = payload.get("result")
        validations = payload.get("validations")
        if validations:
            raise ValidationError(f"OPNsense validation failed for {path}: {str(validations)[:300]}")
        if isinstance(result, str) and result.strip().lower() in ("failed", "error"):
            detail = payload.get("errorMessage") or payload.get("error") or result
            raise ValidationError(f"OPNsense rejected {path}: {str(detail)[:300]}")
        if isinstance(payload.get("status"), str) and payload["status"].strip().lower() in ("failed", "error"):
            raise ValidationError(f"OPNsense rejected {path}: {payload['status'][:200]}")

    def _request(self, method, path, payload=None, query=None):
        if not isinstance(path, str) or not path.startswith("/api/") or "?" in path or "#" in path:
            raise ValueError("API path must be an absolute /api/... path without query or fragment")
        url = self.base_url + path
        if query:
            url += "?" + urlencode(query)
        data = None if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {"Authorization": f"Basic {self._auth}", "Accept": "application/json", "User-Agent": "KIRA-gateway/1.0"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = Request(url, data=data, headers=headers, method=method)
        for attempt in range(self.retries + 1):
            try:
                with (self._opener or urlopen)(request, timeout=self.timeout, context=self._ssl_context) as response:
                    raw = response.read(MAX_RESPONSE_BYTES + 1)
            except HTTPError as error:
                try:
                    detail = _error_detail(error.read(2048))
                finally:
                    error.close()
                message = f"OPNsense HTTP {error.code} for {method} {path}: {detail}"
                if error.code in (401, 403):
                    raise AuthenticationError(message) from error
                if error.code == 404:
                    raise NotFoundError(message) from error
                if error.code in (400, 422):
                    raise ValidationError(message) from error
                if 500 <= error.code <= 599:
                    if attempt < self.retries:
                        self._sleep(min(self.backoff * (2 ** attempt), MAX_BACKOFF_SECONDS))
                        continue
                    raise UnreachableError(message) from error
                raise APIResponseError(message) from error
            except (URLError, TimeoutError, OSError) as error:
                cause = error.reason if isinstance(error, URLError) else error
                if isinstance(cause, ssl.SSLError):
                    raise APIResponseError(f"TLS verification failed for OPNsense API at {self.base_url}: {cause}") from error
                if isinstance(error, URLError) and not isinstance(cause, (OSError, TimeoutError, socket.gaierror)):
                    raise APIResponseError(f"Could not establish OPNsense API connection: {cause}") from error
                retryable = isinstance(cause, (ConnectionError, TimeoutError, socket.gaierror)) or (
                    isinstance(cause, OSError) and cause.errno in NETWORK_ERRNOS
                )
                if retryable and attempt < self.retries:
                    self._sleep(min(self.backoff * (2 ** attempt), MAX_BACKOFF_SECONDS))
                    continue
                raise UnreachableError(f"Could not reach OPNsense API at {self.base_url}: {error}") from error
            if len(raw) > MAX_RESPONSE_BYTES:
                raise APIResponseError("OPNsense API response exceeded the configured size limit")
            if not raw.strip():
                return {}
            try:
                result = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise APIResponseError(f"OPNsense returned invalid JSON for {method} {path}") from error
            self._check_payload(result, path)
            return result
        raise UnreachableError(f"Could not reach OPNsense API at {self.base_url}")

    def _list(self, path, *, query=None, page_size=200):
        if isinstance(page_size, bool) or not isinstance(page_size, int) or not 1 <= page_size <= 1000:
            raise ValueError("page_size must be between 1 and 1000")
        query = dict(query or {})
        query.setdefault("current", 1)
        query.setdefault("rowCount", page_size)
        rows = []
        seen = set()
        for _ in range(1000):
            result = self._request("GET", path, query=query)
            if isinstance(result, list):
                page, total = result, len(result)
            elif isinstance(result, dict) and isinstance(result.get("rows"), list):
                page = result["rows"]
                try:
                    total = int(result.get("total", len(page)))
                except (ValueError, TypeError):
                    total = len(page)
            else:
                raise APIResponseError(f"OPNsense returned an invalid list from {path}")
            count_before = len(rows)
            for item in page:
                if not isinstance(item, dict):
                    continue
                identity = item.get("uuid")
                if identity and identity in seen:
                    continue
                if identity:
                    seen.add(identity)
                normalized = dict(item)
                if "description" not in normalized and "descr" in normalized:
                    normalized["description"] = normalized["descr"]
                rows.append(normalized)
            if not page or len(rows) == count_before or len(rows) >= total:
                return rows
            query = {**query, "current": int(query.get("current", 1)) + 1}
        raise APIResponseError(f"OPNsense list exceeded the maximum page count for {path}")

    def list_aliases(self, **query):
        return self._list("/api/firewall/alias/searchItem", query=query)

    def add_alias(self, alias):
        result = self._request("POST", "/api/firewall/alias/addItem", {"alias": alias})
        return self._extract_uuid(result, "/api/firewall/alias/addItem")

    def update_alias(self, object_id, alias):
        return self._request("POST", f"/api/firewall/alias/setItem/{self._path_id(object_id)}", {"alias": alias})

    def delete_alias(self, object_id):
        return self._request("POST", f"/api/firewall/alias/delItem/{self._path_id(object_id)}", {})

    def list_filter_rules(self, **query):
        return self._list("/api/firewall/filter/searchRule", query=query)

    def add_filter_rule(self, rule):
        result = self._request("POST", "/api/firewall/filter/addRule", {"rule": rule})
        return self._extract_uuid(result, "/api/firewall/filter/addRule")

    def update_filter_rule(self, object_id, rule):
        return self._request("POST", f"/api/firewall/filter/setRule/{self._path_id(object_id)}", {"rule": rule})

    def delete_filter_rule(self, object_id):
        return self._request("POST", f"/api/firewall/filter/delRule/{self._path_id(object_id)}", {})

    def apply(self):
        return self._request("POST", "/api/firewall/filter/apply", {})

    def reconfigure_aliases(self):
        return self._request("POST", "/api/firewall/alias/reconfigure", {})

    reconfigure = reconfigure_aliases

    def read_dhcp_leases(self, backend="dnsmasq", **query):
        paths = {
            "dnsmasq": "/api/dnsmasq/leases/search",
            "kea": "/api/kea/leases/search",
            "dhcpv4": "/api/dhcpv4/leases/searchLease",
        }
        if backend not in paths:
            raise ValueError("DHCP backend must be dnsmasq, kea, or dhcpv4")
        return self._request("GET", paths[backend], query=query or None)

    def read_gateway_status(self):
        return self._request("GET", "/api/routes/gateway/status")

    def read_interface_status(self, interface=None, details=True):
        if interface is not None:
            return self._request("GET", f"/api/interfaces/overview/getInterface/{self._path_id(interface)}")
        if not isinstance(details, bool):
            raise ValueError("details must be a boolean")
        return self._request("GET", f"/api/interfaces/overview/interfacesInfo/{int(details)}")

    @staticmethod
    def _extract_uuid(result, path):
        if isinstance(result, dict):
            value = result.get("uuid")
            if not value and isinstance(result.get("result"), dict):
                value = result["result"].get("uuid")
            if isinstance(value, str) and value.strip():
                return value.strip()
        raise APIResponseError(f"OPNsense did not return a UUID for {path}")

    @staticmethod
    def _unwrap(result, key):
        if isinstance(result, dict) and isinstance(result.get(key), dict):
            return result[key]
        return result if isinstance(result, dict) else {}

    # Compatibility aliases for the existing KIRA OPNsense backend.
    search_aliases = list_aliases
    search_rules = list_filter_rules
    set_alias = update_alias
    del_alias = delete_alias
    add_rule = add_filter_rule
    set_rule = update_filter_rule
    del_rule = delete_filter_rule
    apply_filter = apply

    def get_alias(self, object_id):
        try:
            result = self._request("GET", f"/api/firewall/alias/getItem/{self._path_id(object_id)}")
            return self._unwrap(result, "alias")
        except NotFoundError:
            return None

    def get_rule(self, object_id):
        try:
            result = self._request("GET", f"/api/firewall/filter/getRule/{self._path_id(object_id)}")
            return self._unwrap(result, "rule")
        except NotFoundError:
            return None

    add_rule = add_filter_rule
