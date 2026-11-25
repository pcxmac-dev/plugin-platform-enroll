"""The plugin conforms to the class contract (plugin API 2.2): liminal_libs.sources.conformance, read from the plugin
alone (nothing runs); its icon is one the platform draws; its gates are declared."""
from __future__ import annotations

import re

import plugin_platform_enroll as module
from liminal_libs.sources.conformance import assert_module_conforms
from liminal_libs.ui import STATIC


def test_the_plugin_conforms_to_the_class_contract():
    found = assert_module_conforms(module)
    assert found and all(p.api == "2.2" and not p.is_record for p in found)
    assert {p.SYSTEM for p in found} == {"platform"} and {p.KIND for p in found} == {"machine"}
    assert {p.name for p in found} == {"enroll"} and {p.MODE for p in found} == {"on_demand"}


def test_its_icon_is_one_the_platforms_page_draws():
    drawn = set(re.findall(r"^\s*([a-z]+):\s*'", (STATIC / "icons.js").read_text(encoding="utf-8"), re.M))
    assert module.MACHINE.ICON in drawn


def test_every_change_is_the_pages_and_the_service_hooks_are_named():
    """Every hook that changes something is the page's alone (PAGE_ONLY_HOOKS) or another plugin's alone
    (PLUGIN_ONLY_HOOKS: the Droplet's user data, the broker); the reads change nothing."""
    p = module.MACHINE
    own = set(p.HOOKS) - set(module.MachinePlugin.HOOKS)
    assert set(p.READ_HOOKS) | set(p.PAGE_ONLY_HOOKS) | set(p.PLUGIN_ONLY_HOOKS) | {"wireguard_peers"} >= own
    assert not set(p.PAGE_ONLY_HOOKS) & set(p.PLUGIN_ONLY_HOOKS)
    assert {"publish_endpoint", "open_wireguard_port", "issue_password", "approve_peer"} <= set(p.PAGE_ONLY_HOOKS)
    assert set(p.SERVICE_HOOKS) <= set(p.HOOKS) and set(p.READ_HOOKS) <= set(p.HOOKS)


def test_the_version_is_said_the_same_everywhere():
    from pathlib import Path

    root = Path(module.__file__).parents[2]
    assert f'version = "{module.__version__}"' in (root / "pyproject.toml").read_text(encoding="utf-8")
    assert f"## {module.__version__} " in (root / "CHANGELOG.md").read_text(encoding="utf-8")
