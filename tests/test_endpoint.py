"""The endpoint's container: asked of the container plugin's standard hooks alone (a stand-in here), publishing no port
by default; the two ports refused until a setting allows them, then asked twice; the image's files hold what the
design says (a fixed command, no shell, no forwarding, no TTY, a host key on a volume)."""
from __future__ import annotations

import pytest

from liminal_libs.instances import Refusal
from plugin_platform_enroll import endpoint, page

import standins

DIGEST = "sha256:" + "ab" * 32


def picked(login):
    login.save("ENROLL_CONTAINER_PLUGIN", "docker")
    login.save("ENROLL_CONTAINER_TARGET", "wsl-ubuntu")
    login.save("ENROLL_BASE_DIGEST", DIGEST)


def test_nothing_publishes_a_port_by_default(plugin, login, containers):
    picked(login)
    for action in ("install", "start", "stop", "restart", "remove"):
        plugin.endpoint_plan(action)
    plans = [a for a in containers.asked if a[0] == "service_plan"]
    assert [a[1] for a in plans] == ["install", "start", "stop", "restart", "remove"]
    assert all(a[2] == "enroll/endpoint" and a[4] == "wsl-ubuntu" for a in plans)
    assert endpoint.published_ports(plans[0][3]) == [] and all(a[3] is None for a in plans[1:])
    assert endpoint.published_ports(endpoint.spec(base_digest=DIGEST)) == []
    for hook in ("publish_endpoint", "open_wireguard_port"):
        with pytest.raises(Refusal, match="your decision"):
            getattr(plugin, hook)(accept_internet=True)
    assert len(containers.asked) == 5  # the refusals asked nothing


def test_2222_is_published_only_once_allowed_and_confirmed(plugin, login, containers):
    picked(login)
    login.save("ENROLL_ALLOW_PORT_2222", "Yes please")  # not exactly yes
    with pytest.raises(Refusal, match="your decision"):
        plugin.publish_endpoint(accept_internet=True)
    login.save("ENROLL_ALLOW_PORT_2222", "yes")
    for not_true in (False, "true", 1, None):
        with pytest.raises(Refusal) as e:
            plugin.publish_endpoint(accept_internet=not_true)
        assert e.value.accept == page.ACCEPT_INTERNET
    assert containers.asked == []
    plugin.publish_endpoint(accept_internet=True)
    (_, action, sid, spec, target, options), = containers.asked
    assert action == "update" and options == {"accept_lan": True}
    assert endpoint.published_ports(spec) == [{"name": "ssh", "container": 22, "host": 2222, "protocol": "tcp",
                                               "lan": True, "about": endpoint.published_ports(spec)[0]["about"]}]


def test_51820_is_the_firewall_plugins_to_open_once_allowed(plugin, login):
    login.save("ENROLL_ALLOW_PORT_51820", "yes")
    with pytest.raises(Refusal) as e:
        plugin.open_wireguard_port()
    assert e.value.accept == page.ACCEPT_INTERNET
    with pytest.raises(Refusal, match="no firewall plugin offers"):
        plugin.open_wireguard_port(accept_internet=True)

    class Firewall:
        HOOKS = ("wireguard_listen",)

        def __init__(self):
            self.asked = []

        def wireguard_listen(self, port):
            self.asked.append(port)
            return {"plan": "f-1"}
    fw = Firewall()
    plugin.app.others["firewall-windows"] = fw
    assert plugin.open_wireguard_port(accept_internet=True)["plugin"] == "firewall-windows" and fw.asked == [51820]


def test_a_container_plugin_without_the_standard_hooks_runs_nothing(tmp_path, clock, login):
    import plugin_platform_enroll as module

    class OldDocker:
        HOOKS = ("refresh", "pull")

        def refresh(self):
            raise AssertionError("never asked")

        def pull(self, image):
            raise AssertionError("never asked")
    p = module.EnrollPlugin(state=tmp_path / "e", clock=clock)
    p.attach(standins.FakeApp(docker=OldDocker()), login)
    picked(login)
    with pytest.raises(Refusal, match="answers no service_plan"):
        p.endpoint_plan("install")
    login.save("ENROLL_CONTAINER_TARGET", None)
    with pytest.raises(Refusal, match="no container plugin is picked"):
        p.endpoint_plan("install")


def test_the_spec_builds_only_on_a_pinned_base_and_hands_the_token_by_environment(plugin, login, containers):
    login.save("ENROLL_CONTAINER_PLUGIN", "docker")
    login.save("ENROLL_CONTAINER_TARGET", "wsl-ubuntu")
    with pytest.raises(endpoint.EndpointRefused, match="not pinned"):
        plugin.endpoint_plan("install")
    login.save("ENROLL_BASE_DIGEST", DIGEST)
    plugin.endpoint_plan("install")
    spec = containers.asked[0][3]
    (part,) = spec["parts"]
    build = part["image"]["build"]
    assert build["args"] == {"BASE": f"{endpoint.BASE_REF}@{DIGEST}"} and build["base"]["digest"] == DIGEST
    assert part["secrets"] == [{"variable": "ENROLL_BROKER_TOKEN", "env": "ENROLL_BROKER_TOKEN",
                                "about": part["secrets"][0]["about"]}]
    token = login.env["ENROLL_BROKER_TOKEN"]
    assert len(token) >= 40 and token not in repr(spec)  # the value is the container plugin's to read, never in a spec
    assert part["volumes"][0]["path"] == "/etc/ssh/keys" and part["readable"][0]["path"] == endpoint.HOST_KEY_FILE
    assert set(build["context"]) == {"sshd_config", "enroll_gate.py", "entrypoint.sh"}
    assert not any(k in part for k in ("privileged", "network", "cap_add", "host_path"))


def test_the_host_key_is_pinned_only_when_its_fingerprint_agrees(plugin, login, containers):
    from plugin_platform_enroll import keys as keysmod

    picked(login)
    host = standins.ed25519("host", "enroll-endpoint")
    containers.host_key = host + "\n"
    with pytest.raises(Refusal, match="not the fingerprint typed"):
        plugin.pin_host_key("SHA256:wrong")
    assert "ENROLL_HOST_KEY" not in login.env
    fp = keysmod.parse(host).fingerprint
    assert plugin.pin_host_key(fp) == {"ok": True, "fingerprint": fp}
    assert login.env["ENROLL_HOST_KEY"] == " ".join(host.split()[:2])
    assert ("hosted_file", "enroll/endpoint", "sshd", "hostkey") in containers.asked


def test_the_image_holds_a_fixed_command_no_shell_no_forwarding_no_tty():
    files = endpoint.image_files()
    assert all("\r" not in text for text in files.values())
    sshd = {}
    match = None
    for line in files["sshd_config"].splitlines():
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        if words[0] == "Match":
            match = words[2]
            continue
        sshd.setdefault(match, {})[words[0]] = " ".join(words[1:])
    top = sshd[None]
    for word, value in {"PermitTTY": "no", "DisableForwarding": "yes", "AllowTcpForwarding": "no",
                        "AllowAgentForwarding": "no", "X11Forwarding": "no", "PermitTunnel": "no",
                        "PermitUserRC": "no", "PermitRootLogin": "no", "PasswordAuthentication": "no",
                        "PubkeyAuthentication": "no", "AuthorizedKeysFile": "none", "AllowUsers": "enroll channel",
                        "ForceCommand": "/usr/local/bin/enroll-gate refuse",
                        "HostKey": "/etc/ssh/keys/ssh_host_ed25519_key"}.items():
        assert top[word] == value, word
    assert sshd["enroll"]["ForceCommand"] == "/usr/local/bin/enroll-gate enroll"
    assert "PubkeyAuthentication" not in sshd["enroll"]
    assert sshd["channel"]["ForceCommand"] == "/usr/local/bin/enroll-gate channel"
    assert sshd["channel"]["AuthenticationMethods"] == "publickey" and sshd["channel"]["ExposeAuthInfo"] == "yes"
    assert "Subsystem" not in files["sshd_config"]  # no sftp
    docker = files["Dockerfile"]
    assert "VOLUME /etc/ssh/keys" in docker and "EXPOSE 22" in docker and "FROM ${BASE}" in docker
    assert 'if [ ! -s "$key" ]' in files["entrypoint.sh"]  # the host key made once, then kept
    assert "unset ENROLL_BROKER_TOKEN" in files["entrypoint.sh"]


def test_the_enrolled_channel_knows_its_key_from_sshd_not_the_client(plugin, token, tmp_path):
    import io
    import json

    gate = standins.gate()
    line = standins.ed25519("a")
    plugin.enroll("web1", plugin.issue_password("web1")["shown_once"], line)
    auth = tmp_path / "auth"
    auth.write_text("publickey " + " ".join(line.split()[:2]) + "\n", encoding="ascii")
    out = io.StringIO()
    sent = json.dumps({"op": "wireguard", "public_key": standins.wg_key("a"), "key": standins.ed25519("other")})
    assert gate.main(["channel"], stdin=io.StringIO(sent + "\n"), stdout=out, environ={"SSH_USER_AUTH": str(auth)},
                     asker=lambda r: plugin.broker(token, r)) == 0
    assert plugin.wireguard_requests()[0]["account"] == "web1"
    out = io.StringIO()
    assert gate.main(["channel"], stdin=io.StringIO(sent + "\n"), stdout=out, environ={},
                     asker=lambda r: plugin.broker(token, r)) == 1


def test_the_page_offers_its_hooks_and_marks_the_ports_as_the_users(plugin):
    status = plugin.status()
    hooks = {f["hook"] for f in status["forms"]}
    assert {"issue_password", "revoke_key", "approve_peer", "revoke_peer", "publish_endpoint",
            "open_wireguard_port"} <= hooks <= set(plugin.HOOKS)
    assert all(a["form"] in {f["id"] for f in status["forms"]} for a in status["actions"])
    facts = dict(status["tables"][0]["rows"])
    assert "your decision" in facts["2222/TCP"] and "your decision" in facts["51820/UDP"]
    assert status["valid"] and status["present"]
