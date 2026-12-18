"""OPNsense REST API enforcement backend for the KIRA gateway agent.

The backend manages only OPNsense aliases and filter rules that it created.
Ownership is proven two ways: UUIDs are recorded in a state file on the agent
host, and every object created carries a marker with this agent's random owner
id.  Foreign objects are never adopted, overwritten, or deleted.
"""
from datetime import datetime
import copy
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import tempfile
import time
import uuid as uuid_module

from backends import Backend, Capability
from opnsense_client import OPNsenseClient, OPNsenseAPIError as OPNsenseError
from policy import active_policies_from_rules


OWNER_MARKER = "KIRA managed"
ALIAS_NAMES = {"allow": "KIRA_ALLOW_V4", "block": "KIRA_BLOCK_V4"}
STATE_VERSION = 1
LOGGER = logging.getLogger("kira.gateway.opnsense")
MAX_LEASES = 1000
MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")


class OwnershipError(OPNsenseError):
    """Raised when an OPNsense object is not owned by this KIRA agent."""


class ReconciliationError(OPNsenseError):
    """A policy change failed and includes the outcome of its rollback."""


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
                allowed_keys = ("allow", "block", "admin") if section == "rules" else ("allow", "block")
                if key not in allowed_keys or not isinstance(entry, dict):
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
    effective = _effective_policy_networks(policies)
    for action in ("allow", "block"):
        if not effective[action]:
            continue
        aliases[action] = {
            "name": ALIAS_NAMES[action],
            "type": "network",
            "content": "\n".join(str(network) for network in effective[action]),
            "description": description_for(owner_id, f"{action} IPv4 destinations"),
            "enabled": "1",
        }
    return aliases


def _effective_policy_networks(policies):
    def ipv4(values):
        networks = (ipaddress.ip_network(value, strict=False) for value in values)
        return list(ipaddress.collapse_addresses(network for network in networks if network.version == 4))

    allow = ipv4(policies.get("allow", ()))
    block = ipv4(policies.get("block", ()))
    effective_block = []
    for network in block:
        fragments = [network]
        for allowed in allow:
            next_fragments = []
            for fragment in fragments:
                if allowed.supernet_of(fragment) or allowed == fragment:
                    continue
                if fragment.supernet_of(allowed):
                    next_fragments.extend(fragment.address_exclude(allowed))
                else:
                    next_fragments.append(fragment)
            fragments = next_fragments
        effective_block.extend(fragments)
    return {
        "allow": sorted(allow, key=lambda item: (int(item.network_address), item.prefixlen)),
        "block": sorted(ipaddress.collapse_addresses(effective_block), key=lambda item: (int(item.network_address), item.prefixlen)),
    }


def desired_rules(owner_id, options, policies=None):
    rules = {}
    if policies is None:
        actions = ("allow", "block")
    else:
        effective = _effective_policy_networks(policies)
        actions = tuple(action for action in ("allow", "block") if effective[action])
    # Always assign ordering explicitly. Relying on OPNsense's implicit rule
    # placement could put a KIRA block rule ahead of the permanent admin path.
    base_sequence = options.get("sequence")
    if base_sequence is None:
        base_sequence = 1
    rules["admin"] = {
        "enabled": "1",
        "action": "pass",
        "interface": options["interface"],
        "direction": "in",
        "ipprotocol": "inet",
        "protocol": "any",
        "source_net": options.get("management_source", options["source_network"]),
        "destination_net": options.get("management_destination", "lanip"),
        "descr": description_for(owner_id, "permanent LAN management access"),
    }
    rules["admin"]["sequence"] = str(base_sequence)
    for index, action in enumerate(actions, start=1):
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


class OPNsenseBackend(Backend):
    def __init__(self, client, state_store, options):
        self.client = client
        self.state_store = state_store
        self.options = options

    @classmethod
    def capabilities(cls):
        return {Capability.ENFORCE_IP_RULES}

    def _load_or_create_state(self):
        state = self.state_store.load()
        if state is None:
            state = self.state_store.new_state()
        return state

    @staticmethod
    def _coerce_policies(value, now=None):
        if isinstance(value, dict) and "allow" in value and "block" in value:
            return _effective_policy_networks(value)
        return _effective_policy_networks(active_policies_from_rules(value, now))

    @staticmethod
    def _row_marker(row, kind):
        key = "description" if kind == "alias" else "descr"
        return row.get(key) or row.get("description") or row.get("descr")

    @staticmethod
    def _entry(kind, object_uuid, value):
        label = value.get("name") if kind == "alias" else value.get("descr")
        return {"uuid": object_uuid, "name": str(label or "")}

    def _build_reconciliation(self, policies, state):
        """Read current objects and return a deterministic, write-free diff."""
        owner_id = state["owner_id"]
        desired_alias = desired_aliases(owner_id, policies)
        desired_rule = desired_rules(owner_id, self.options, policies)
        alias_rows = self.client.search_aliases()
        rule_rows = self.client.search_rules()
        alias_by_uuid = {row.get("uuid"): row for row in alias_rows if isinstance(row, dict) and row.get("uuid")}
        rule_by_uuid = {row.get("uuid"): row for row in rule_rows if isinstance(row, dict) and row.get("uuid")}
        current_aliases = {}
        current_rules = {}

        # A state-file UUID is never trusted on its own. Re-read every tracked
        # object and verify the marker before it can be changed or removed.
        for action, entry in list(state["aliases"].items()):
            current = self.client.get_alias(entry["uuid"])
            if current is None:
                state["aliases"].pop(action)
                continue
            _verify_owned_alias(current, owner_id)
            current_aliases[action] = current
            alias_by_uuid[entry["uuid"]] = current
        for action, entry in list(state["rules"].items()):
            current = self.client.get_rule(entry["uuid"])
            if current is None:
                state["rules"].pop(action)
                continue
            _verify_owned_rule(current, owner_id)
            current_rules[action] = current
            rule_by_uuid[entry["uuid"]] = current

        owned_alias_rows = {
            object_uuid: row for object_uuid, row in alias_by_uuid.items()
            if _is_owned(self._row_marker(row, "alias"), owner_id)
        }
        owned_rule_rows = {
            object_uuid: row for object_uuid, row in rule_by_uuid.items()
            if _is_owned(self._row_marker(row, "rule"), owner_id)
        }

        # Adopt an already-created, correctly marked object if the local ledger
        # missed its UUID (for example, after interruption while saving state).
        for action, desired in desired_alias.items():
            if action in current_aliases:
                continue
            matches = sorted(
                (row for row in owned_alias_rows.values() if row.get("name") == desired["name"]),
                key=lambda row: row["uuid"],
            )
            if matches:
                row = matches[0]
                current = self.client.get_alias(row["uuid"]) or row
                _verify_owned_alias(current, owner_id)
                current_aliases[action] = current
                state["aliases"][action] = self._entry("alias", row["uuid"], current)
            else:
                conflict = next((row for row in alias_by_uuid.values() if row.get("name") == desired["name"]), None)
                if conflict is not None:
                    raise OwnershipError(
                        f"OPNsense alias {desired['name']!r} already exists without this agent's ownership marker; refusing to change it"
                    )

        for action, desired in desired_rule.items():
            if action in current_rules:
                continue
            matches = sorted(
                (row for row in owned_rule_rows.values() if row.get("descr") == desired["descr"]),
                key=lambda row: row["uuid"],
            )
            if matches:
                row = matches[0]
                current = self.client.get_rule(row["uuid"]) or row
                _verify_owned_rule(current, owner_id)
                current_rules[action] = current
                state["rules"][action] = self._entry("rule", row["uuid"], current)
            else:
                conflict = next((row for row in rule_by_uuid.values() if row.get("descr") == desired["descr"]), None)
                if conflict is not None:
                    raise OwnershipError("An OPNsense filter rule conflicts with a KIRA-managed rule name; refusing to change it")

        selected_alias_ids = {entry["uuid"] for action, entry in state["aliases"].items() if action in desired_alias and action in current_aliases}
        selected_rule_ids = {entry["uuid"] for action, entry in state["rules"].items() if action in desired_rule and action in current_rules}
        operations = []
        for action in desired_alias:
            desired = desired_alias.get(action)
            current = current_aliases.get(action)
            entry = state["aliases"].get(action)
            if desired is not None and current is None:
                operations.append({"kind": "alias", "action": action, "verb": "create", "before": None, "after": desired, "uuid": None})
            elif desired is not None and _alias_differs(current, desired):
                operations.append({"kind": "alias", "action": action, "verb": "update", "before": current, "after": desired, "uuid": entry["uuid"]})

        for action in desired_rule:
            desired = desired_rule.get(action)
            current = current_rules.get(action)
            entry = state["rules"].get(action)
            if desired is not None and current is None:
                operations.append({"kind": "rule", "action": action, "verb": "create", "before": None, "after": desired, "uuid": None})
            elif desired is not None and _rule_differs(current, desired):
                operations.append({"kind": "rule", "action": action, "verb": "update", "before": current, "after": desired, "uuid": entry["uuid"]})

        # Delete filter rules before aliases because OPNsense refuses to remove
        # aliases that remain referenced by a firewall rule.
        for object_uuid, row in owned_rule_rows.items():
            if object_uuid not in selected_rule_ids:
                current = self.client.get_rule(object_uuid) or row
                _verify_owned_rule(current, owner_id)
                operations.append({"kind": "rule", "action": "obsolete", "verb": "delete", "before": current, "after": None, "uuid": object_uuid})
        for object_uuid, row in owned_alias_rows.items():
            if object_uuid not in selected_alias_ids:
                current = self.client.get_alias(object_uuid) or row
                _verify_owned_alias(current, owner_id)
                operations.append({"kind": "alias", "action": "obsolete", "verb": "delete", "before": current, "after": None, "uuid": object_uuid})

        target_state = copy.deepcopy(state)
        target_state["aliases"] = {
            action: self._entry("alias", state["aliases"][action]["uuid"], desired)
            for action, desired in desired_alias.items()
            if action in state["aliases"]
        }
        target_state["rules"] = {
            action: self._entry("rule", state["rules"][action]["uuid"], desired)
            for action, desired in desired_rule.items()
            if action in state["rules"]
        }
        return operations, target_state

    @staticmethod
    def _operation_label(operation):
        kind = "firewall rule" if operation["kind"] == "rule" else "alias"
        label = operation["action"]
        if operation["kind"] == "alias" and operation["after"] is not None:
            label = operation["after"]["name"]
        elif operation["kind"] == "alias" and operation["before"] is not None:
            label = operation["before"].get("name", label)
        elif operation["kind"] == "rule" and operation["verb"] == "delete":
            label = operation["before"].get("descr", label)
        return f"{operation['verb'].upper()} {kind} {label}"

    def plan(self, policies, now=None):
        """Return a human-readable current-vs-desired diff without API writes."""
        policies = self._coerce_policies(policies, now)
        stored = self.state_store.load()
        state = copy.deepcopy(stored) if stored is not None else self.state_store.new_state()
        operations, _ = self._build_reconciliation(policies, state)
        if not operations:
            return "No OPNsense changes required."
        return "OPNsense policy plan:\n" + "\n".join(f"- {self._operation_label(operation)}" for operation in operations)

    def apply_policy(self, rules, now=None):
        """Evaluate schedules and reconcile the active IPv4 policy set."""
        return self.sync(self._coerce_policies(rules, now))

    def apply(self, policies):
        return self.sync(policies)

    def sync(self, policies):
        policies = self._coerce_policies(policies)
        original = self.state_store.load()
        state = copy.deepcopy(original) if original is not None else self.state_store.new_state()
        operations, proposed = self._build_reconciliation(policies, state)
        pending_alias = bool(state.get("pending_alias_reconfigure"))
        pending_filter = bool(state.get("pending_filter_apply"))
        result = {"aliases_created": 0, "aliases_updated": 0, "aliases_deleted": 0,
                  "rules_created": 0, "rules_updated": 0, "rules_deleted": 0}
        applied = []
        commit_kinds = {operation["kind"] for operation in operations}
        if pending_alias:
            commit_kinds.add("alias")
        if pending_filter:
            commit_kinds.add("rule")

        try:
            for operation in operations:
                kind, verb, action = operation["kind"], operation["verb"], operation["action"]
                if kind == "alias":
                    if verb == "create":
                        object_uuid = self.client.add_alias(operation["after"])
                        operation["uuid"] = object_uuid
                        proposed["aliases"][action] = self._entry("alias", object_uuid, operation["after"])
                    elif verb == "update":
                        self.client.set_alias(operation["uuid"], operation["after"])
                        proposed["aliases"][action] = self._entry("alias", operation["uuid"], operation["after"])
                    else:
                        self.client.del_alias(operation["uuid"])
                else:
                    if verb == "create":
                        object_uuid = self.client.add_rule(operation["after"])
                        operation["uuid"] = object_uuid
                        proposed["rules"][action] = self._entry("rule", object_uuid, operation["after"])
                    elif verb == "update":
                        self.client.set_rule(operation["uuid"], operation["after"])
                        proposed["rules"][action] = self._entry("rule", operation["uuid"], operation["after"])
                    else:
                        self.client.del_rule(operation["uuid"])
                applied.append(operation)
                plural = "aliases" if kind == "alias" else "rules"
                result[f"{plural}_{'created' if verb == 'create' else 'updated' if verb == 'update' else 'deleted'}"] += 1

            # Alias reconfigure also reloads the filter while skipping the
            # alias phase, then refreshes aliases. One endpoint commits both
            # kinds of changes when aliases changed.
            if "alias" in commit_kinds:
                self.client.reconfigure_aliases()
            elif "rule" in commit_kinds:
                self.client.apply_filter()
            proposed["pending_alias_reconfigure"] = False
            proposed["pending_filter_apply"] = False
            proposed["last_successful_sync_at"] = datetime.now().astimezone().isoformat()
            if original is None or proposed != original or operations:
                self.state_store.save(proposed)
        except Exception as error:
            rollback_errors = self._rollback(applied, original, operations)
            message = f"OPNsense policy reconciliation failed: {error}"
            if rollback_errors:
                message += "; rollback was incomplete: " + "; ".join(rollback_errors)
            else:
                message += "; previous policy was restored"
            raise ReconciliationError(message) from error

        result["active"] = True
        result["managed_aliases"] = {key: value["uuid"] for key, value in proposed["aliases"].items()}
        result["managed_rules"] = {key: value["uuid"] for key, value in proposed["rules"].items()}
        if operations:
            LOGGER.info("OPNsense policy sync changed: %s", ", ".join(self._operation_label(operation) for operation in operations))
        else:
            LOGGER.info("OPNsense policy sync made no firewall changes")
        return result

    def _rollback(self, applied, original, operations):
        rollback_state = copy.deepcopy(original) if original is not None else self.state_store.new_state()
        errors = []
        touched = set()
        for operation in reversed(applied):
            kind = operation["kind"]
            try:
                if operation["verb"] == "create":
                    if operation.get("uuid"):
                        (self.client.del_alias if kind == "alias" else self.client.del_rule)(operation["uuid"])
                    touched.add(kind)
                elif operation["verb"] == "update":
                    (self.client.set_alias if kind == "alias" else self.client.set_rule)(operation["uuid"], operation["before"])
                    touched.add(kind)
                else:
                    object_uuid = (self.client.add_alias if kind == "alias" else self.client.add_rule)(operation["before"])
                    touched.add(kind)
                    if operation["action"] in rollback_state["aliases" if kind == "alias" else "rules"]:
                        rollback_state["aliases" if kind == "alias" else "rules"][operation["action"]] = self._entry(kind, object_uuid, operation["before"])
            except Exception as rollback_error:
                errors.append(f"restore {kind} {operation['action']}: {rollback_error}")
        try:
            if "alias" in touched:
                self.client.reconfigure_aliases()
            elif "rule" in touched:
                self.client.apply_filter()
        except Exception as rollback_error:
            errors.append(f"reapply restored policy: {rollback_error}")
        if errors:
            rollback_state["pending_alias_reconfigure"] = "alias" in touched
            rollback_state["pending_filter_apply"] = "rule" in touched
        try:
            self.state_store.save(rollback_state)
        except Exception as state_error:
            errors.append(f"save recovery state: {state_error}")
        return errors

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
        # The permanent admin path rule is intentionally not part of stop().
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
        policies = self._coerce_policies(policies)
        status = self._status_base(policies)
        state = self.state_store.load()
        if state is None:
            status.update({
                "active": False, "filter_table": False, "nat_table": True,
                "managed_aliases": {}, "managed_rules": {}, "ownership_ok": True,
            })
            return status
        owner_id = state["owner_id"]
        expected_aliases = desired_aliases(owner_id, policies)
        expected_rules = desired_rules(owner_id, self.options, policies)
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
        for action, entry in state["rules"].items():
            rule = self.client.get_rule(entry["uuid"])
            if rule is None:
                continue
            try:
                _verify_owned_rule(rule, owner_id)
                present_rules += 1
            except OwnershipError as error:
                errors.append(str(error))
        aliases_ok = (
            present_aliases == len(expected_aliases)
            and set(state["aliases"]) == set(expected_aliases)
        )
        rules_ok = (
            present_rules == len(expected_rules)
            and set(state["rules"]) == set(expected_rules)
        )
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

    @staticmethod
    def _rows(payload):
        if isinstance(payload, list):
            return [row for row in payload if isinstance(row, dict)]
        if isinstance(payload, dict):
            rows = payload.get("rows", payload.get("items", []))
            if isinstance(rows, list):
                return [row for row in rows if isinstance(row, dict)]
        return []

    @staticmethod
    def _lease_expiry(row, now):
        lease_type = str(row.get("lease_type", row.get("type", ""))).lower()
        value = row.get("expire", row.get("expires", row.get("ends", row.get("expiry"))))
        if lease_type == "static" or value in (None, "", 0, "0", 0x7FFFFFFF, str(0x7FFFFFFF), "never", "infinite"):
            return "Static", False
        try:
            timestamp = float(value)
        except (TypeError, ValueError):
            try:
                expiry = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            except ValueError:
                return str(value)[:64], False
            return expiry.astimezone().isoformat(timespec="minutes"), expiry.timestamp() <= now
        if timestamp <= now:
            return "", True
        return datetime.fromtimestamp(timestamp).astimezone().isoformat(timespec="minutes"), False

    def list_leases(self):
        """Return current DHCP leases in the shape used by KIRA's Devices page."""
        backend = self.options.get("dhcp_backend", "dnsmasq")
        payload = self.client.read_dhcp_leases(backend)
        now = time.time()
        leases = {}
        for row in self._rows(payload):
            address = row.get("address", row.get("ip", row.get("ipaddr", "")))
            mac = row.get("hwaddr", row.get("mac", row.get("mac_address", "")))
            try:
                address = str(ipaddress.ip_address(str(address)))
            except ValueError:
                continue
            if ipaddress.ip_address(address).version != 4:
                continue
            mac = str(mac).strip().lower().replace("-", ":")
            if not MAC_RE.fullmatch(mac):
                continue
            expires_at, expired = self._lease_expiry(row, now)
            if expired:
                continue
            hostname = row.get("hostname", row.get("host", ""))
            if hostname in (None, "*", "-"):
                hostname = ""
            lease = {
                "address": address,
                "mac": mac,
                "hostname": str(hostname)[:255],
                "expires_at": expires_at,
                "device_name": "",
                "profile": "",
                "traffic": None,
            }
            leases[(mac, address)] = lease
            if len(leases) >= MAX_LEASES:
                break
        return sorted(leases.values(), key=lambda row: (row["hostname"].casefold(), row["address"]))

    @staticmethod
    def _unwrap_values(payload):
        if not isinstance(payload, dict):
            return {}
        payload = payload.get("message", payload)
        if not isinstance(payload, dict):
            return {}
        return {
            key: (value.get("value") if isinstance(value, dict) else value)
            for key, value in payload.items()
        }

    @staticmethod
    def _counter_value(row, name):
        candidates = [row.get(name), row.get(f"{name}_count")]
        stats = row.get("statistics") or row.get("counters")
        if isinstance(stats, dict):
            candidates.extend((stats.get(name), stats.get(name.replace("_", " "))))
        for candidate in candidates:
            if isinstance(candidate, dict):
                candidate = candidate.get("value")
            try:
                if candidate not in (None, "", "~", "-"):
                    return max(0, int(float(candidate)))
            except (TypeError, ValueError):
                continue
        return 0

    def get_status(self, rules, now=None):
        """Return the dashboard status payload, degrading safely if API access fails."""
        policies = self._coerce_policies(rules, now)
        try:
            status = self.status(policies)
            gateway_payload = self.client.read_gateway_status()
            gateway_rows = self._rows(gateway_payload)
            wanted_gateway = str(self.options.get("wan_gateway") or self.options.get("wan_interface") or "").casefold()
            gateway = next((row for row in gateway_rows if str(row.get("name", "")).casefold() == wanted_gateway), None)
            if gateway is None:
                gateway = next((row for row in gateway_rows if str(row.get("default", "")).lower() in ("1", "true", "yes")), None)
            if gateway is None and gateway_rows:
                gateway = gateway_rows[0]
            raw_gateway_state = str((gateway or {}).get("status", "unknown")).strip().lower()
            gateway_online = raw_gateway_state in ("none", "online", "up", "active", "ok")
            gateway_state = "online" if gateway_online else "degraded" if raw_gateway_state in ("loss", "delay", "warning") else "down" if raw_gateway_state in ("down", "offline") else "unknown"

            interface_state = "unknown"
            forwarded = {"packets": 0, "bytes": 0}
            try:
                interface_payload = self.client.read_interface_status(self.options.get("wan_interface"))
                interface = self._unwrap_values(interface_payload)
                interface_state = str(interface.get("status", "unknown")).lower()
                forwarded = {
                    "packets": self._counter_value(interface, "packets transmitted"),
                    "bytes": self._counter_value(interface, "bytes transmitted"),
                }
            except OPNsenseError:
                pass

            counters = {"packets": 0, "bytes": 0}
            state = self.state_store.load()
            owner_id = state["owner_id"] if state else None
            for row in self._rows(self.client.search_rules(show_all=1)):
                if owner_id is None or not _is_owned(self._row_marker(row, "rule"), owner_id):
                    continue
                action = str(row.get("action", "")).lower()
                if action in ("block", "reject", "drop"):
                    counters["packets"] += self._counter_value(row, "packets")
                    counters["bytes"] += self._counter_value(row, "bytes")

            lease_available = True
            try:
                self.list_leases()
            except OPNsenseError:
                lease_available = False
            active = bool(status["filter_table"] and gateway_online and interface_state not in ("down", "no carrier"))
            status.update({
                "backend": "opnsense",
                "available": True,
                "degraded": not active or not lease_available,
                "active": active,
                "wan_gateway_state": gateway_state,
                "wan_gateway": gateway or {},
                "wan_default_route": gateway_online,
                "ipv4_forwarding": active,
                "forwarding_state": "active" if active else "degraded",
                "wan_interface_state": interface_state,
                "forwarded": forwarded,
                "blocked": counters,
                "nat_table": True,
                "kira-gateway": "active" if active else "degraded",
                "kira-dhcp": "active" if lease_available else "unavailable",
                "kira-policy-sync.timer": "unknown",
                "service_state": "active" if active else "degraded",
                "last_successful_sync_at": (state or {}).get("last_successful_sync_at"),
                "last_updated": datetime.now().astimezone().isoformat(),
            })
            return status
        except OPNsenseError as error:
            status = self._status_base(policies)
            state = self.state_store.load()
            status.update({
                "backend": "opnsense",
                "available": False,
                "active": False,
                "degraded": True,
                "wan_default_route": False,
                "ipv4_forwarding": False,
                "forwarding_state": "unavailable",
                "wan_gateway_state": "unknown",
                "wan_interface_state": "unknown",
                "filter_table": False,
                "nat_table": False,
                "kira-gateway": "unavailable",
                "kira-dhcp": "unavailable",
                "kira-policy-sync.timer": "unknown",
                "service_state": "unavailable",
                "managed_aliases": {},
                "managed_rules": {},
                "last_successful_sync_at": (state or {}).get("last_successful_sync_at"),
                "last_updated": datetime.now().astimezone().isoformat(),
                "errors": [str(error)[:240]],
            })
            return status
