"""OPNsense REST API enforcement backend for the KIRA gateway agent.

The backend manages only OPNsense aliases and filter rules that it created.
Ownership is proven two ways: UUIDs are recorded in a state file on the agent
host, and every object created carries a marker with this agent's random owner
id.  Foreign objects are never adopted, overwritten, or deleted.
"""
from datetime import datetime
import json
import os
from pathlib import Path
import tempfile
import uuid as uuid_module

from opnsense_client import OPNsenseClient, OPNsenseAPIError as OPNsenseError


OWNER_MARKER = "KIRA managed"
ALIAS_NAMES = {"allow": "KIRA_ALLOW_V4", "block": "KIRA_BLOCK_V4"}
STATE_VERSION = 1


class OwnershipError(OPNsenseError):
    """Raised when an OPNsense object is not owned by this KIRA agent."""


def owner_marker(owner_id):
    return f"{OWNER_MARKER} [{owner_id}]"


def description_for(owner_id, text):
    description = f"{owner_marker(owner_id)}: {text}"
    return description[:255]


def _normalize_enabled(value):
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, (int, float)):
        return "1" if value else "0"
    return "1" if str(value).strip().lower() in ("1", "true", "yes", "on") else "0"


def _normalize_lines(value):
    if value is None:
        return ()
    items = value if isinstance(value, (list, tuple)) else str(value).replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return tuple(sorted(str(item).strip() for item in items if str(item).strip()))


def _normalize_scalar(value):
    if isinstance(value, (list, tuple)):
        return str(value[0]) if len(value) == 1 else ",".join(str(item) for item in value)
    return str(value)


def _is_owned(description, owner_id):
    return isinstance(description, str) and description.startswith(owner_marker(owner_id))


class StateStore:
    """Agent-local ownership ledger for OPNsense object UUIDs."""

    def __init__(self, path, base_url=""):
        self.path = Path(path)
        if not self.path.is_absolute():
            raise ValueError("OPNsense state path must be absolute")
        self.base_url = base_url.rstrip("/")

    def new_state(self):
        return {
            "version": STATE_VERSION,
            "owner_id": uuid_module.uuid4().hex,
            "url": self.base_url,
            "aliases": {},
            "rules": {},
        }

    def load(self):
        if not self.path.exists():
            return None
        try:
            if self.path.stat().st_size > 1024 * 1024:
                raise ValueError("OPNsense state file is too large")
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except OSError as error:
            raise OPNsenseError(f"Could not read OPNsense state file: {error}") from error
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise OPNsenseError("OPNsense state file contains invalid JSON") from error
        if not isinstance(data, dict) or data.get("version") != STATE_VERSION:
            raise OPNsenseError("OPNsense state file has an unsupported format")
        owner_id = data.get("owner_id")
        if not isinstance(owner_id, str) or not owner_id.strip():
            raise OPNsenseError("OPNsense state file is missing owner_id")
        stored_url = data.get("url")
        if not isinstance(stored_url, str) or stored_url.rstrip("/") != self.base_url:
            raise OPNsenseError("OPNsense state file belongs to a different OPNsense URL")
        for section in ("aliases", "rules"):
            entries = data.get(section)
            if not isinstance(entries, dict):
                raise OPNsenseError("OPNsense state file is missing managed object UUIDs")
            for key, entry in entries.items():
                if key not in ("allow", "block") or not isinstance(entry, dict):
                    raise OPNsenseError("OPNsense state file has an invalid object entry")
                if not isinstance(entry.get("uuid"), str) or not entry["uuid"].strip():
                    raise OPNsenseError("OPNsense state file has an invalid object UUID")
                if not isinstance(entry.get("name"), str) or not entry["name"].strip():
                    raise OPNsenseError("OPNsense state file has an invalid object name")
        return data

    def save(self, state):
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        content = json.dumps(state, indent=2, sort_keys=True) + "\n"
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.path.parent, delete=False) as target:
                target.write(content)
                temp_path = Path(target.name)
            os.chmod(temp_path, 0o600)
            os.replace(temp_path, self.path)
        except OSError as error:
            if temp_path is not None:
                try:
                    temp_path.unlink()
                except OSError:
                    pass
            raise OPNsenseError(f"Could not write OPNsense state file: {error}") from error


def desired_aliases(owner_id, policies):
    aliases = {}
    for action in ("allow", "block"):
        aliases[action] = {
            "name": ALIAS_NAMES[action],
            "type": "network",
            "content": "\n".join(str(network) for network in policies[action]),
            "description": description_for(owner_id, f"{action} IPv4 destinations"),
            "enabled": "1",
        }
    return aliases


def desired_rules(owner_id, options):
    rules = {}
    base_sequence = options.get("sequence")
    for index, action in enumerate(("block", "allow")):
        rule = {
            "enabled": "1",
            "action": "block" if action == "block" else "pass",
            "interface": options["interface"],
            "direction": "in",
            "ipprotocol": "inet",
            "protocol": "any",
            "source_net": options["source_network"],
            "destination_net": ALIAS_NAMES[action],
            "descr": description_for(owner_id, f"{action} IPv4 destinations"),
        }
        if base_sequence is not None:
            rule["sequence"] = str(base_sequence + index)
        rules[action] = rule
    return rules


def _alias_differs(existing, desired):
    if not isinstance(existing, dict):
        return True
    if str(existing.get("name", "")) != desired["name"]:
        return True
    if str(existing.get("type", "")) != desired["type"]:
        return True
    if _normalize_enabled(existing.get("enabled", "1")) != desired["enabled"]:
        return True
    if _normalize_lines(existing.get("content")) != _normalize_lines(desired["content"]):
        return True
    return str(existing.get("description", "")) != desired["description"]


def _existing_rule_value(existing, key):
    if key in existing:
        return existing[key]
    if key == "descr" and "description" in existing:
        return existing.get("description")
    if key in ("source_net", "destination_net"):
        nested = existing.get("source" if key == "source_net" else "destination")
        if isinstance(nested, dict):
            return nested.get("network") or nested.get("address")
    return None


def _rule_differs(existing, desired):
    if not isinstance(existing, dict):
        return True
    for key, wanted in desired.items():
        current = _existing_rule_value(existing, key)
        if key == "enabled":
            if _normalize_enabled(current if current is not None else "1") != wanted:
                return True
        elif key in ("interface", "source_net", "destination_net", "sequence", "descr", "action", "ipprotocol", "protocol", "direction"):
            current_text = _normalize_scalar(current) if current is not None else ""
            if current_text != str(wanted):
                return True
        else:
            if str(current if current is not None else "") != str(wanted):
                return True
    return False


def _verify_owned_alias(alias, owner_id):
    if not _is_owned(alias.get("description"), owner_id):
        raise OwnershipError("Refusing to modify an OPNsense alias that was not created by this KIRA agent")


def _verify_owned_rule(rule, owner_id):
    if not _is_owned(rule.get("descr"), owner_id):
        raise OwnershipError("Refusing to modify an OPNsense firewall rule that was not created by this KIRA agent")


class OPNsenseBackend:
    def __init__(self, client, state_store, options):
        self.client = client
        self.state_store = state_store
        self.options = options

    def _load_or_create_state(self):
        state = self.state_store.load()
        if state is None:
            state = self.state_store.new_state()
        return state

    def apply(self, policies):
        return self.sync(policies)

    def sync(self, policies):
        state = self._load_or_create_state()
        owner_id = state["owner_id"]
        aliases = desired_aliases(owner_id, policies)
        rules = desired_rules(owner_id, self.options)

        # Preflight: verify every tracked object still exists and is ours before
        # making any change.  A foreign object must block all writes.
        existing_aliases = {}
        existing_rules = {}
        missing_entries = False
        for action in ("allow", "block"):
            entry = state["aliases"].get(action)
            if not entry:
                continue
            current = self.client.get_alias(entry["uuid"])
            if current is None:
                state["aliases"].pop(action)
                missing_entries = True
                continue
            _verify_owned_alias(current, owner_id)
            existing_aliases[action] = current
        for action in ("allow", "block"):
            entry = state["rules"].get(action)
            if not entry:
                continue
            current = self.client.get_rule(entry["uuid"])
            if current is None:
                state["rules"].pop(action)
                missing_entries = True
                continue
            _verify_owned_rule(current, owner_id)
            existing_rules[action] = current

        # Check alias names against foreign objects before creating anything.
        listed_aliases = self.client.search_aliases()
        names_to_uuids = {}
        for row in listed_aliases:
            if isinstance(row, dict) and isinstance(row.get("name"), str):
                names_to_uuids[row["name"]] = row.get("uuid")
        tracked_uuids = {entry["uuid"] for entry in state["aliases"].values()}
        for action in ("allow", "block"):
            if action in existing_aliases:
                continue
            wanted_name = aliases[action]["name"]
            conflict = names_to_uuids.get(wanted_name)
            if conflict and conflict not in tracked_uuids:
                raise OwnershipError(
                    f"OPNsense alias {wanted_name!r} already exists and was not created by this KIRA agent; refusing to overwrite it"
                )

        result = {
            "aliases_created": 0,
            "aliases_updated": 0,
            "rules_created": 0,
            "rules_updated": 0,
            "aliases_deleted": 0,
            "rules_deleted": 0,
        }
        if missing_entries:
            self.state_store.save(state)

        alias_changed = False
        for action in ("allow", "block"):
            desired = aliases[action]
            entry = state["aliases"].get(action)
            if entry and action in existing_aliases:
                if _alias_differs(existing_aliases[action], desired):
                    state["pending_alias_reconfigure"] = True
                    self.state_store.save(state)
                    self.client.set_alias(entry["uuid"], desired)
                    result["aliases_updated"] += 1
                    alias_changed = True
            else:
                object_uuid = self.client.add_alias(desired)
                state["aliases"][action] = {"uuid": object_uuid, "name": desired["name"]}
                state["pending_alias_reconfigure"] = True
                self.state_store.save(state)
                result["aliases_created"] += 1
                alias_changed = True
        if alias_changed or state.get("pending_alias_reconfigure"):
            self.client.reconfigure_aliases()
            state["pending_alias_reconfigure"] = False
            self.state_store.save(state)

        rule_changed = False
        for action in ("allow", "block"):
            desired = rules[action]
            entry = state["rules"].get(action)
            if entry and action in existing_rules:
                if _rule_differs(existing_rules[action], desired):
                    state["pending_filter_apply"] = True
                    self.state_store.save(state)
                    self.client.set_rule(entry["uuid"], desired)
                    result["rules_updated"] += 1
                    rule_changed = True
            else:
                object_uuid = self.client.add_rule(desired)
                state["rules"][action] = {"uuid": object_uuid, "name": desired["descr"]}
                state["pending_filter_apply"] = True
                self.state_store.save(state)
                result["rules_created"] += 1
                rule_changed = True
        if rule_changed or state.get("pending_filter_apply"):
            self.client.apply_filter()
            state["pending_filter_apply"] = False
            self.state_store.save(state)

        result["active"] = True
        result["managed_aliases"] = {key: value["uuid"] for key, value in state["aliases"].items()}
        result["managed_rules"] = {key: value["uuid"] for key, value in state["rules"].items()}
        return result

    def stop(self):
        state = self.state_store.load()
        if state is None:
            return {"aliases_deleted": 0, "rules_deleted": 0, "active": False}
        owner_id = state["owner_id"]

        # Preflight deletes too: never remove a foreign object even if its UUID
        # somehow appears in the local state file.
        rules_to_delete = {}
        aliases_to_delete = {}
        missing_rules = []
        missing_aliases = []
        for action in ("allow", "block"):
            entry = state["rules"].get(action)
            if not entry:
                continue
            current = self.client.get_rule(entry["uuid"])
            if current is None:
                missing_rules.append(action)
            else:
                _verify_owned_rule(current, owner_id)
                rules_to_delete[action] = entry
        for action in ("allow", "block"):
            entry = state["aliases"].get(action)
            if not entry:
                continue
            current = self.client.get_alias(entry["uuid"])
            if current is None:
                missing_aliases.append(action)
            else:
                _verify_owned_alias(current, owner_id)
                aliases_to_delete[action] = entry

        result = {"aliases_deleted": 0, "rules_deleted": 0, "active": False}
        changed = bool(missing_rules or missing_aliases)
        for action in missing_rules:
            state["rules"].pop(action, None)
        for action in missing_aliases:
            state["aliases"].pop(action, None)
        if rules_to_delete:
            state["pending_filter_apply"] = True
            self.state_store.save(state)
        for action, entry in rules_to_delete.items():
            self.client.del_rule(entry["uuid"])
            state["rules"].pop(action, None)
            self.state_store.save(state)
            result["rules_deleted"] += 1
            changed = True
        if rules_to_delete:
            self.client.apply_filter()
            state["pending_filter_apply"] = False
            self.state_store.save(state)
        elif state.get("pending_filter_apply"):
            self.client.apply_filter()
            state["pending_filter_apply"] = False
            changed = True
        if aliases_to_delete:
            state["pending_alias_reconfigure"] = True
            self.state_store.save(state)
        for action, entry in aliases_to_delete.items():
            self.client.del_alias(entry["uuid"])
            state["aliases"].pop(action, None)
            self.state_store.save(state)
            result["aliases_deleted"] += 1
            changed = True
        if aliases_to_delete:
            self.client.reconfigure_aliases()
            state["pending_alias_reconfigure"] = False
            self.state_store.save(state)
        if changed:
            self.state_store.save(state)
        return result

    def _status_base(self, policies, result=None):
        return {
            "backend": "opnsense",
            "available": True,
            "wan_interface": self.options.get("wan_interface") or "OPNsense",
            "lan_interface": self.options["interface"],
            "lan_address": self.options["source_network"],
            "active_ip_allow_rules": len(policies["allow"]),
            "active_ip_block_rules": len(policies["block"]),
            "forwarded": {"packets": 0, "bytes": 0},
            "blocked": {"packets": 0, "bytes": 0},
            "devices": [],
            "last_updated": datetime.now().astimezone().isoformat(),
        }

    def status_after_sync(self, policies, result):
        status = self._status_base(policies, result)
        status.update({
            "active": bool(result.get("active")),
            "filter_table": bool(result.get("managed_aliases")) and bool(result.get("managed_rules")),
            "nat_table": True,
            "managed_aliases": result.get("managed_aliases", {}),
            "managed_rules": result.get("managed_rules", {}),
        })
        return status

    def status(self, policies):
        status = self._status_base(policies)
        state = self.state_store.load()
        if state is None:
            status.update({
                "active": False, "filter_table": False, "nat_table": True,
                "managed_aliases": {}, "managed_rules": {}, "ownership_ok": True,
            })
            return status
        owner_id = state["owner_id"]
        present_aliases = 0
        present_rules = 0
        errors = []
        for action in ("allow", "block"):
            entry = state["aliases"].get(action)
            if not entry:
                continue
            alias = self.client.get_alias(entry["uuid"])
            if alias is None:
                continue
            try:
                _verify_owned_alias(alias, owner_id)
                present_aliases += 1
            except OwnershipError as error:
                errors.append(str(error))
        for action in ("allow", "block"):
            entry = state["rules"].get(action)
            if not entry:
                continue
            rule = self.client.get_rule(entry["uuid"])
            if rule is None:
                continue
            try:
                _verify_owned_rule(rule, owner_id)
                present_rules += 1
            except OwnershipError as error:
                errors.append(str(error))
        aliases_ok = present_aliases == 2 and len(state["aliases"]) == 2
        rules_ok = present_rules == 2 and len(state["rules"]) == 2
        status.update({
            "active": aliases_ok and rules_ok and not errors,
            "filter_table": aliases_ok and rules_ok,
            "nat_table": True,
            "ownership_ok": not errors,
            "managed_aliases": {key: value["uuid"] for key, value in state["aliases"].items()},
            "managed_rules": {key: value["uuid"] for key, value in state["rules"].items()},
        })
        if errors:
            status["errors"] = errors[:5]
        return status
