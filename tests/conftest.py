"""Nothing in these tests runs a program, starts a container or reaches the network: every command is a stand-in's
(the container plugin, the Droplet's ssh, ssh-keyscan and wg are stand-ins), a process started or a connection made is
refused, no program is found on PATH, and the environment's own login is never lent (a test that forgot to attach
its login would otherwise keep pairs in this user's real environment variables)."""
from __future__ import annotations

import shutil
import socket
import subprocess
import urllib.request

import pytest

import plugin_platform_enroll as module
from liminal_libs.apps import authorization
from liminal_libs.sources import plugin as plugin_mod

import standins


@pytest.fixture(autouse=True)
def nothing_runs(monkeypatch):
    def refused(*a, **k):
        __tracebackhide__ = True
        raise AssertionError("a test started a process, reached for the network or the user's environment")
    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)
    monkeypatch.setattr(socket, "create_connection", refused)
    monkeypatch.setattr(socket.socket, "connect", refused)
    monkeypatch.setattr(urllib.request, "urlopen", refused)
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: None)
    monkeypatch.setattr(authorization, "lent_login", refused)
    monkeypatch.setattr(plugin_mod, "lent_login", refused, raising=False)
    monkeypatch.delenv("LIMINAL_PLATFORM_DIR", raising=False)


class Clock:
    def __init__(self, t: float = 1_800_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def login():
    return standins.login()


@pytest.fixture
def containers():
    return standins.FakeContainers()


@pytest.fixture
def plugin(tmp_path, clock, login, containers):
    """The plugin attached to a stand-in platform holding a stand-in container plugin, its data folder in tmp."""
    p = module.EnrollPlugin(state=tmp_path / "enroll", clock=clock)
    p.attach(standins.FakeApp(docker=containers), login)
    return p


@pytest.fixture
def token(plugin, login):
    """The broker's token, as the endpoint holds it."""
    return plugin._token()
