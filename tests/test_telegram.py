"""Telegram alerts: the bot built into the master's 3x-ui sends them around the clock. Telegram is blocked from Russia,
so the bot reaches it through a local SOCKS entry over the cascades; the app sets the panel's bot up and checks it."""
import pytest
import yaml

from xui_fleet import api, config
from xui_fleet import xrayconf as xc
from xui_fleet.config import FleetConfig, TelegramNotify
from xui_fleet.reconcile import Reconciler

TOKEN = "1234567890:AAH" + "x" * 32


def cfg(**tg):
    return FleetConfig.model_validate({"version": 1, "master": {"name": "ru", "host": "1.1.1.1"},
                                       "notify": {"telegram": tg}})


def test_recipients_and_events_are_checked():
    t = TelegramNotify(enabled=True, chat_id=" 123456789 , -1001234567890:42", events=["load", "servers"])
    assert t.chat_id == "123456789,-1001234567890:42"
    assert t.events == ["servers", "load"]  # always in one order: no difference that is not one
    assert t.panel_events() == "node.down,node.up,xray.crash,cpu.high,memory.high"
    for bad in ({"chat_id": "@me"}, {"events": ["spam"]}, {"report": "hourly"}, {"expire_days": -1}):
        with pytest.raises(ValueError):
            TelegramNotify(**bad)


def test_only_what_differs_from_the_defaults_is_written(tmp_path):
    path = tmp_path / "fleet.yaml"
    path.write_text(yaml.safe_dump({"version": 1, "master": {"name": "ru", "host": "1.1.1.1"}}), encoding="utf-8")
    config.set_telegram(path, enabled=True)
    config.set_telegram(path, chat_id="123456789", report="weekly")
    assert yaml.safe_load(path.read_text(encoding="utf-8"))["notify"] == {
        "telegram": {"enabled": True, "chat_id": "123456789", "report": "weekly"}}
    with pytest.raises(ValueError):
        config.set_telegram(path, chat_id="nope")


def _settings(**kw):
    s = {"tgBotEnable": False, "tgBotToken": "", "hasTgBotToken": False, "tgBotProxy": "", "tgBotChatId": "",
         "tgRunTime": "@daily", "tgBotBackup": False, "tgLang": "en-US", "tgEnabledEvents": "login.attempt,cpu.high",
         "expireDiff": 0, "trafficDiff": 0}
    s.update(kw)
    return s


def test_the_panels_bot_is_set_from_the_settings_and_goes_out_through_the_cascades():
    rec = Reconciler(None, cfg(enabled=True, chat_id="123456789", events=["servers", "cascades"], expire_days=5))
    s, changed = _settings(hasTgBotToken=True), []
    rec._ensure_telegram(s, changed)
    assert s["tgBotEnable"] is True and s["tgBotProxy"] == xc.TG_PROXY and s["tgBotChatId"] == "123456789"
    assert s["tgEnabledEvents"] == "node.down,node.up,xray.crash,outbound.down,outbound.up"
    assert (s["tgLang"], s["tgRunTime"], s["expireDiff"], s["trafficDiff"]) == ("ru-RU", "@daily", 5, 1)
    assert s["tgBotToken"] == ""  # never written back: the panel keeps the token it has when the field comes empty
    assert changed == ["уведомления в Telegram включены"]
    again = []
    rec._ensure_telegram(s, again)
    assert again == []  # applied twice: nothing more to change


def test_without_a_token_the_bot_stays_off_and_says_so_once_a_recipient_is_set():
    rec = Reconciler(None, cfg(enabled=True, chat_id="123456789"))
    s = _settings()
    rec._ensure_telegram(s, [])
    assert s["tgBotEnable"] is False and any("нет токена" in w for w in rec.report.warnings)
    connecting = Reconciler(None, cfg(enabled=True))  # step 1, before the token is handed over: no alarm
    connecting._ensure_telegram(_settings(), [])
    assert not connecting.report.warnings


def test_a_bot_set_up_in_the_panel_by_hand_is_left_alone_and_ours_is_switched_off():
    own = _settings(tgBotEnable=True, hasTgBotToken=True, tgBotChatId="42", tgBotProxy="socks5://my:1080")
    before = dict(own)
    Reconciler(None, cfg())._ensure_telegram(own, [])
    assert own == before
    ours = _settings(tgBotEnable=True, hasTgBotToken=True, tgBotProxy=xc.TG_PROXY)
    changed = []
    Reconciler(None, cfg(enabled=False))._ensure_telegram(ours, changed)
    assert ours["tgBotEnable"] is False and ours["tgBotProxy"] == "" and changed == ["уведомления в Telegram выключены"]


def test_the_way_out_to_telegram_in_the_xray_template_comes_and_goes_cleanly():
    tpl = {"inbounds": [{"tag": "api", "listen": "127.0.0.1", "port": 62789}], "outbounds": [{"tag": "direct"}],
           "routing": {"rules": [{"inboundTag": ["api"], "outboundTag": "api"}]}}
    routes = {"in-a": {"tag": "fleet-out-a"}, "in-b": {"tag": "fleet-out-b"}}
    on = xc.merge_template(tpl, routes, tg_proxy=True)
    tg_in = next(i for i in on["inbounds"] if i["tag"] == xc.TG_TAG)
    assert (tg_in["listen"], tg_in["port"], tg_in["protocol"]) == ("127.0.0.1", xc.TG_PORT, "socks")  # never public
    bal = on["routing"]["balancers"][0]
    assert bal["selector"] == ["fleet-out-"] and bal["strategy"]["type"] == "leastPing" and bal["fallbackTag"] == "fleet-out-a"
    assert on["burstObservatory"]["subjectSelector"] == ["fleet-out-"]
    assert on["routing"]["rules"][1] == {"type": "field", "ruleTag": xc.TG_TAG, "inboundTag": [xc.TG_TAG], "balancerTag": xc.TG_TAG}
    assert xc.merge_template(on, routes, tg_proxy=True) == on  # stable: no restart on every run
    assert xc.merge_template(on, routes, tg_proxy=False) == xc.merge_template(tpl, routes)  # off: nothing left
    assert xc.TG_TAG not in str(xc.merge_template(tpl, {}, tg_proxy=True))  # no cascade yet: no way out to offer


class _SSH:
    def __init__(self, out):
        self.out, self.scripts = out, []

    def connect(self):
        return self

    def run(self, script, check=True, timeout=0):
        self.scripts.append(script)
        from xui_fleet.ssh import Result
        return Result(0, self.out, "")

    def close(self):
        pass


@pytest.fixture
def fleet(tmp_path, monkeypatch):
    from xui_fleet import service
    from xui_fleet.engine import Fleet
    monkeypatch.setattr(service, "APP_DIR", tmp_path / "data")
    path = tmp_path / "fleet.yaml"
    path.write_text(yaml.safe_dump({"version": 1, "master": {"name": "ru", "host": "1.1.1.1"},
                                    "notify": {"telegram": {"enabled": True, "chat_id": "123456789"}}}), encoding="utf-8")
    return Fleet(path)


def test_telegram_is_called_on_the_master_through_the_cascades_and_the_token_stays_off_command_lines(fleet, monkeypatch):
    ssh = _SSH('{"ok": true, "result": {"username": "family_vpn_bot"}}')
    monkeypatch.setattr(fleet, "ssh", lambda server: ssh)
    assert fleet.telegram_api("getMe", token=TOKEN) == {"username": "family_vpn_bot"}
    script = ssh.scripts[0]
    command, _, rest = script.partition("\n")
    assert f"--socks5-hostname 127.0.0.1:{xc.TG_PORT}" in command and "-K -" in command and TOKEN not in command
    assert f'url = "https://api.telegram.org/bot{TOKEN}/getMe"' in rest  # on curl's stdin, not in its arguments
    ssh.out = '{"ok": true, "result": {}}'
    fleet.state.update("ru", tg_token=TOKEN, tg_bot="family_vpn_bot")
    assert "@family_vpn_bot" in fleet.telegram_test()
    assert 'data-urlencode = "chat_id=123456789"' in ssh.scripts[-1]


@pytest.mark.parametrize("out,match", [('{"ok": false, "error_code": 401, "description": "Unauthorized"}', "не принял токен"),
                                       ('{"ok": false, "error_code": 403, "description": "Forbidden: bot was blocked by the user"}', "Старт"),
                                       ("", "не ответил через каскады")])
def test_telegram_errors_say_what_to_do(fleet, monkeypatch, out, match):
    monkeypatch.setattr(fleet, "ssh", lambda server: _SSH(out))
    with pytest.raises(Exception, match=match):
        fleet.telegram_api("getMe", token=TOKEN)


def test_a_token_that_is_not_one_is_refused_before_anything_runs(fleet, monkeypatch):
    monkeypatch.setattr(fleet, "apply", lambda **kw: pytest.fail("must not touch the servers"))
    with pytest.raises(Exception, match="не похоже на токен"):
        fleet.connect_telegram("hello")


def test_the_page_refuses_a_bad_recipient_before_writing(tmp_path):
    path = tmp_path / "fleet.yaml"
    path.write_text(yaml.safe_dump({"version": 1, "master": {"name": "ru", "host": "1.1.1.1"}}), encoding="utf-8")
    from xui_fleet.engine import Fleet

    class App:
        def __init__(self):
            self.path = path

            class job:
                running = False
            self.job = job

        def fleet(self, log=None):
            return Fleet(path)
    before = path.read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="Telegram ID"):
        api.dispatch(App(), "POST", "/api/notify/telegram", {"chat_id": "@me"})
    assert path.read_text(encoding="utf-8") == before


def test_a_repair_the_app_starts_by_itself_is_told_in_telegram(monkeypatch):
    """The master's bot knows nothing about what the app fixed on its own: its outcome goes to Telegram, a failure too."""
    import pytest
    from xui_fleet import ui
    told = []

    class F:
        def heal_reality(self, name):
            return f"Готово: подключения {name} теперь маскируются под new.example"

        def fix_warp(self, name):
            raise RuntimeError("Cloudflare не отвечает")

        def notify_admin(self, text):
            told.append(text)
            return True

    class A:
        def fleet(self, log=None):
            return F()
    out = ui._repair_and_tell(A(), print, "Автозамена сайта маскировки на de", "heal_reality", "de")
    assert out.startswith("Готово") and "Автозамена сайта маскировки на de" in told[-1] and "new.example" in told[-1]
    with pytest.raises(RuntimeError):
        ui._repair_and_tell(A(), print, "Автопочинка WARP на de", "fix_warp", "de")
    assert "не получилось" in told[-1] and "Cloudflare не отвечает" in told[-1]
