"""SSH to a server that does not answer from this computer goes through the master — and comes back to the
direct path once it works again. No real network: the two ways in are replaced by fakes."""
import time

import pytest

from xui_fleet import ssh as sshmod
from xui_fleet.config import SSHConfig
from xui_fleet.ssh import SSH, SSHError, SSHUnreachable
from xui_fleet.state import State


class FakeClient:
    def __init__(self, via):
        self.via = via

    def get_transport(self):
        return self

    def set_keepalive(self, _):
        pass

    def close(self):
        pass


def server(tmp_path, direct, via_master, notes):
    """`direct` / `via_master`: a FakeClient, or an exception to raise."""
    s = SSH("de", "198.51.100.20", SSHConfig(password="p"), State(tmp_path / "state.json"),
            jump=lambda: None, note=notes.append)

    def answer(what):
        if isinstance(what, BaseException):
            raise what
        return what
    s._open = lambda timeout, sock=None, opener=None: answer(direct)  # type: ignore[assignment]
    s._open_via_master = lambda port: answer(via_master)  # type: ignore[assignment]
    return s


def test_unreachable_directly_goes_through_the_master_and_remembers_it(tmp_path):
    notes = []
    s = server(tmp_path, SSHUnreachable("timeout"), FakeClient("master"), notes).connect()
    assert s._client.via == "master" and s.via_master
    assert State(tmp_path / "state.json").get("de", "ssh_route")["via"] == "master"
    assert any("через главный сервер" in n for n in notes)

    # next time straight through the master: the silent direct path is not waited for again
    notes.clear()
    s2 = server(tmp_path, AssertionError("direct must not be tried"), FakeClient("master"), notes).connect()
    assert s2._client.via == "master" and notes == []  # nothing new to tell


def test_direct_path_is_tried_again_later_and_wins_when_it_works(tmp_path):
    st = State(tmp_path / "state.json")
    st.update("de", ssh_route={"via": "master", "at": time.time() - sshmod.ROUTE_RECHECK - 1})
    notes = []
    s = server(tmp_path, FakeClient("direct"), AssertionError("master must not be used"), notes).connect()
    assert s._client.via == "direct" and not s.via_master
    assert State(tmp_path / "state.json").get("de", "ssh_route")["via"] == "direct"
    assert any("напрямую" in n for n in notes)


def test_a_refused_login_is_not_hidden_behind_the_other_path(tmp_path):
    # wrong password or a changed host key is the same through the master: say it, do not retry elsewhere
    s = server(tmp_path, SSHError("отклонил вход"), AssertionError("master must not be used"), [])
    with pytest.raises(SSHError, match="отклонил вход"):
        s.connect()


def test_down_on_both_paths_says_so(tmp_path):
    s = server(tmp_path, SSHUnreachable("timeout"), SSHUnreachable("с главного тоже не отвечает"), [])
    with pytest.raises(SSHUnreachable, match="ни с этого компьютера, ни через главный сервер"):
        s.connect()


def test_remembered_master_path_gone_falls_back_to_direct(tmp_path):
    st = State(tmp_path / "state.json")
    st.update("de", ssh_route={"via": "master", "at": time.time()})
    s = server(tmp_path, FakeClient("direct"), SSHUnreachable("главный сервер недоступен"), []).connect()
    assert s._client.via == "direct"


def test_without_a_master_path_nothing_changes(tmp_path):
    s = SSH("ru", "203.0.113.10", SSHConfig(password="p"), State(tmp_path / "state.json"))
    s._open = lambda timeout, sock=None, opener=None: (_ for _ in ()).throw(SSHUnreachable("timeout"))  # type: ignore
    with pytest.raises(SSHUnreachable, match="timeout"):
        s.connect()


def test_every_server_but_the_master_gets_the_way_through_the_master(tmp_path):
    from xui_fleet.engine import Fleet
    (tmp_path / "fleet.yaml").write_text("master: {name: ru, host: 203.0.113.10}\n"
                                        "nodes: [{name: de, host: 198.51.100.20}]\n", encoding="utf-8")
    fleet = Fleet(tmp_path / "fleet.yaml", log=lambda m: None)
    node = fleet.ssh(fleet.cfg.nodes[0])
    assert node.jump is not None and node.jump().host == "203.0.113.10" and node.jump().jump is None
    assert fleet.ssh(fleet.cfg.master).jump is None
