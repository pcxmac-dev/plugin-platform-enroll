"""The Droplet's side: the user data the DigitalOcean plugin would send, and the agent it runs at the first boot, on
stand-ins for ssh-keygen, ssh-keyscan, ssh and wg. The endpoint the stand-in ssh reaches is the real gate script
(image/enroll_gate.py) asking the plugin's real broker. A wrong host key stops the enrollment before the password goes
anywhere."""
from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from liminal_libs.apps import asking
from liminal_libs.instances import Refusal
from plugin_platform_enroll import agent, droplet

import standins

HOST = "local.domain.tld"
HOST_KEY = standins.ed25519("the endpoint's host key", "enroll-endpoint")
OTHER_KEY = standins.ed25519("someone else's host key")


def cloud_config(text: str) -> dict:
    assert text.startswith("#cloud-config\n")
    return json.loads(text.split("\n", 1)[1])  # JSON: YAML reads it as it is


def written(doc: dict) -> dict:
    return {f["path"]: f for f in doc["write_files"]}


def test_the_user_data_pins_the_host_key_and_carries_the_password_and_the_agent():
    doc = cloud_config(droplet.user_data(host=HOST, account="web1", password="0123456789ab.secret", host_key=HOST_KEY))
    files = written(doc)
    assert files["/etc/liminal-enroll/known_hosts"]["content"] == f"[{HOST}]:2222 {' '.join(HOST_KEY.split()[:2])}\n"
    assert files["/etc/liminal-enroll/password"]["content"] == "0123456789ab.secret\n"
    assert all(f["owner"] == "root:root" and f["permissions"] in ("0600", "0700") for f in files.values())
    assert json.loads(files["/etc/liminal-enroll/enroll.json"]["content"]) == {
        "host": HOST, "port": 2222, "account": "web1", "wireguard": False}
    assert files[droplet.AGENT]["content"] == droplet.agent_source() and "\r" not in droplet.agent_source()
    assert doc["runcmd"] == [["python3", "-I", droplet.AGENT]] and "packages" not in doc


def test_the_user_data_refuses_what_it_cannot_pin():
    with pytest.raises(ValueError):
        droplet.user_data(host=HOST, account="web1", password="p", host_key=standins.rsa(3072))
    with pytest.raises(ValueError):
        droplet.user_data(host="x;y", account="web1", password="p", host_key=HOST_KEY)
    with pytest.raises(ValueError):
        droplet.user_data(host=HOST, account="web1", password="a\nb", host_key=HOST_KEY)


class Droplet:
    """A Droplet's first boot on stand-ins: its files in tmp (as the user data wrote them), its commands answered here.
    `served` is the host key the endpoint really offers at the key exchange; `scanned` what ssh-keyscan is shown
    (the same, unless a test swaps the key between the two)."""

    def __init__(self, tmp: Path, user_data: str, gate_asker, served=HOST_KEY, scanned=None, wg=False):
        self.folder = tmp / "etc"
        self.folder.mkdir()
        for path, f in written(cloud_config(user_data)).items():
            if path.startswith("/etc/liminal-enroll/"):
                (self.folder / Path(path).name).write_text(f["content"], encoding="utf-8")
        self.key = tmp / "root" / ".ssh" / "liminal_enroll"
        self.ssh_config = tmp / "root" / ".ssh" / "config"
        self.wg_key = tmp / "wg" / "key"
        self.served = served
        self.scanned = scanned if scanned is not None else served
        self.gate_asker = gate_asker
        self.wg = wg
        self.calls: list[tuple[list, str | None]] = []
        self.sent_to_endpoint: list[str] = []
        self.gate = standins.gate()

    def run(self, args, input=None):
        self.calls.append((list(args), input))
        cmd = args[0]
        if cmd == "ssh-keygen":
            f = Path(args[args.index("-f") + 1])
            f.write_text("PRIVATE KEY stand-in\n", encoding="ascii")
            Path(str(f) + ".pub").write_text(standins.ed25519("the droplet's own key", "liminal-enroll:web1") + "\n",
                                             encoding="ascii")
            return 0, "", ""
        if cmd == "ssh-keyscan":
            return 0, f"[{HOST}]:2222 {self.scanned}\n", ""
        if cmd == "ssh":
            known = next(a.split("=", 1)[1] for a in args if a.startswith("UserKnownHostsFile="))
            pinned = Path(known).read_text(encoding="ascii").split()[1:3]
            if pinned != self.served.split()[:2]:  # ssh's own check at the key exchange: nothing is sent
                return 255, "", "Host key verification failed.\r\n"
            self.sent_to_endpoint.append(input)
            user = args[-1].split("@")[0]
            out = io.StringIO()
            env = {}
            if user == "channel":
                auth = self.folder / "ssh_user_auth"
                pub = Path(args[args.index("-i") + 1] + ".pub").read_text(encoding="ascii").split()
                auth.write_text(f"publickey {pub[0]} {pub[1]}\n", encoding="ascii")
                env["SSH_USER_AUTH"] = str(auth)
            code = self.gate.main([user if user == "enroll" else "channel"], stdin=io.StringIO(input), stdout=out,
                                  environ=env, asker=self.gate_asker)
            return code, out.getvalue(), ""
        if cmd == "wg":
            if args[1] == "genkey":
                return 0, "WG PRIVATE stand-in\n", ""
            return 0, standins.wg_key("droplet") + "\n", ""
        raise AssertionError(f"not a command the agent runs: {args}")

    def boot(self) -> int:
        self.said = []
        return agent.main(str(self.folder), run=self.run, key=str(self.key), ssh_config=str(self.ssh_config),
                          wg_key=str(self.wg_key), which=lambda n: "/usr/bin/wg" if self.wg and n == "wg" else None,
                          log=self.said.append)


def ready(plugin, login):
    login.save("ENROLL_PUBLIC_HOST", HOST)
    login.save("ENROLL_ISSUERS", "digitalocean")
    login.save("ENROLL_HOST_KEY", " ".join(HOST_KEY.split()[:2]))


def user_data_for(plugin, login, **kw) -> dict:
    ready(plugin, login)
    with asking.asking("digitalocean"):
        return plugin.droplet_user_data("web1", **kw)


def test_the_agents_own_lines_are_stamped_in_the_logs_form(capsys):
    """0.1.1: the agent's lines in cloud-init's output start with local time to the microsecond, its offset, the pid
    and liminal-enroll (the logs' standard form, written with the standard library alone)."""
    import os
    import re

    from plugin_platform_enroll import agent

    agent._said("enrolled")
    line = capsys.readouterr().out.strip()
    assert re.fullmatch(rf"\d{{4}}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{{6}}[+-]\d\d:\d\d \[pid {os.getpid()} liminal-enroll\] "
                        r"liminal-enroll: enrolled", line)


def test_a_droplet_enrolls_end_to_end_on_stand_ins(plugin, login, token, tmp_path):
    made = user_data_for(plugin, login)
    d = Droplet(tmp_path, made["user_data"], lambda req: plugin.broker(token, req))
    assert d.boot() == 0, d.said
    assert [k["account"] for k in plugin.enrolled_keys()] == ["web1"]
    assert plugin.enrolled_keys()[0]["fingerprint"] == json.loads((d.folder / "enrolled.json").read_text())["fingerprint"]
    assert not (d.folder / "password").exists()  # spent, and gone from the Droplet
    assert "Host liminal-enroll" in d.ssh_config.read_text()
    ssh = [a for a, _ in d.calls if a[0] == "ssh"][0]
    for option in ("StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null", "ForwardAgent=no", "RequestTTY=no",
                   "ClearAllForwardings=yes", "PubkeyAuthentication=no", "PasswordAuthentication=no"):
        assert option in ssh
    assert "PRIVATE" not in d.sent_to_endpoint[0]  # the private key never leaves
    # the same user data booted again: its password is spent
    (tmp_path / "again").mkdir()
    again = Droplet(tmp_path / "again", made["user_data"], lambda req: plugin.broker(token, req))
    assert again.boot() == 5 and len(plugin.enrolled_keys()) == 1


def test_a_wrong_host_key_stops_the_enrollment_before_the_password_is_sent(plugin, login, token, tmp_path):
    made = user_data_for(plugin, login)
    d = Droplet(tmp_path, made["user_data"], lambda req: plugin.broker(token, req), served=OTHER_KEY)
    assert d.boot() == 4
    assert not [a for a, _ in d.calls if a[0] == "ssh"] and not d.sent_to_endpoint  # stopped at the scan
    assert (d.folder / "password").exists() and not (d.folder / "enrolled.json").exists()
    assert plugin.enrolled_keys() == [] and "not the pinned one" in d.said[-1]


def test_a_host_key_swapped_after_the_scan_is_stopped_by_ssh_itself(plugin, login, token, tmp_path):
    """The scan is shown the pinned key, then the endpoint offers another at the key exchange: ssh's strict check
    against the pinned file alone stops it, and the endpoint's command never reads the password."""
    made = user_data_for(plugin, login)
    d = Droplet(tmp_path, made["user_data"], lambda req: plugin.broker(token, req), served=OTHER_KEY, scanned=HOST_KEY)
    assert d.boot() == 4
    assert [a for a, _ in d.calls if a[0] == "ssh"] and not d.sent_to_endpoint
    assert (d.folder / "password").exists() and plugin.enrolled_keys() == []


def test_the_pinned_file_must_name_the_endpoint_once():
    line = f"[{HOST}]:2222 {HOST_KEY}"
    assert agent.pinned_key(line, HOST, 2222) == " ".join(HOST_KEY.split()[:2])
    with pytest.raises(agent.Stop):
        agent.pinned_key(line + "\n" + f"[{HOST}]:2222 {OTHER_KEY}", HOST, 2222)
    with pytest.raises(agent.Stop):
        agent.pinned_key(line, HOST, 22)
    assert not agent.same_key(HOST_KEY, OTHER_KEY) and agent.same_key(HOST_KEY, " ".join(HOST_KEY.split()[:2]))


def test_a_droplet_asks_for_wireguard_over_its_enrolled_channel(plugin, login, token, tmp_path):
    made = user_data_for(plugin, login, wireguard=True)
    assert cloud_config(made["user_data"])["packages"] == ["wireguard-tools"]
    d = Droplet(tmp_path, made["user_data"], lambda req: plugin.broker(token, req), wg=True)
    assert d.boot() == 0, d.said
    waiting = plugin.wireguard_requests()
    assert [(r["account"], r["public_key"]) for r in waiting] == [("web1", standins.wg_key("droplet"))]
    assert plugin.wireguard_peers()["peers"] == []  # waiting for approval
    channel = [a for a, _ in d.calls if a[0] == "ssh" and a[-1].startswith("channel@")][0]
    assert "-i" in channel and "WG PRIVATE" not in "".join(d.sent_to_endpoint)


def test_only_a_named_plugin_may_ask_for_a_droplets_user_data(plugin, login):
    ready(plugin, login)
    for who in (None, asking.PAGE, "linode"):
        with asking.asking(who), pytest.raises(Refusal):
            plugin.droplet_user_data("web1")
    with asking.asking("digitalocean"):
        made = plugin.droplet_user_data("web1", name="web1")
    assert set(made) == {"user_data", "confirm_words", "password_id", "expires", "endpoint_published", "words"}
    assert made["endpoint_published"] is False and "not published" in made["words"]
    assert made["password_id"] in json.dumps(plugin.status())  # waiting, by its id alone


def test_the_endpoint_must_be_ready_for_a_droplets_user_data(plugin, login):
    login.save("ENROLL_ISSUERS", "digitalocean")
    with asking.asking("digitalocean"), pytest.raises(Refusal, match="not ready"):
        plugin.droplet_user_data("web1")


def test_the_agent_says_its_words_stamped_when_given_no_log(tmp_path, capsys):
    """The log-timestamps review (M3): main's own default log is the stamped one (`log or _said`): a run that stops
    at once (no configuration) says why in the logs' form."""
    import os
    import re

    from plugin_platform_enroll import agent

    code = agent.main(str(tmp_path / "nothing here"), run=lambda *a, **k: (1, "", ""), key=str(tmp_path / "k"),
                      ssh_config=str(tmp_path / "c"), wg_key=str(tmp_path / "w"))
    lines = capsys.readouterr().out.strip().splitlines()
    assert code != 0 and lines
    assert all(re.match(rf"\d{{4}}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{{6}}[+-]\d\d:\d\d \[pid {os.getpid()} liminal-enroll\] "
                        r"liminal-enroll: ", one) for one in lines), lines
