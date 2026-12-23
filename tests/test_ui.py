"""The page in a real browser: every script loads, every tab and the main dialogs open, and nothing throws.

Needs Playwright with Chromium and the page served by the program: cargo build --example page.
Servers are not needed: a fleet that is set up in fleet.yaml but not yet applied is enough to draw every part of the page.
"""
import os
import subprocess
from contextlib import contextmanager
from pathlib import Path

import pytest

from playwright import sync_api as playwright

PROGRAM = Path(__file__).parents[1] / "target" / "debug" / "examples" / ("page.exe" if os.name == "nt" else "page")

FLEET = """version: 1
master:
  name: ru
  host: 192.0.2.10
  tls:
    mode: domain
    domain: sub.example.com
    reserve_domains: [reserve.example.com]
nodes:
  - name: de
    host: 192.0.2.20
users:
  - name: alice
"""


@contextmanager
def program(data):
    """The program with its data in this folder; the address of its page."""
    p = subprocess.Popen([PROGRAM, "0"], stdout=subprocess.PIPE, encoding="utf-8", env=dict(os.environ, XUI_FLEET_DATA_DIR=str(data)))
    try:
        yield p.stdout.readline().strip()
    finally:
        p.kill()
        p.wait()


@pytest.fixture
def page_url(tmp_path):
    (tmp_path / "fleet.yaml").write_text(FLEET, encoding="utf-8")
    with program(tmp_path) as url:
        yield url


def test_every_tab_and_main_dialog_opens_without_errors(page_url):
    errors = []
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1100, "height": 800})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
        page.on("console", lambda m: errors.append(f"console: {m.text}") if m.type == "error" else None)
        page.goto(page_url)
        page.wait_for_function("typeof overview !== 'undefined' && overview && overview.configured")

        # the main server card and the node are drawn
        assert page.locator("#nodeCards .card").count() == 2
        # the route map: the RU server and the node, joined by a line (no live data yet: drawn as "unknown")
        assert page.locator("#routeMap svg .rm-box").count() == 2
        # instead of an unexplained «Применить»: the state, and what fixing it would do
        page.wait_for_function("document.getElementById('driftText').textContent === 'Исправить · 1'")
        page.click("#btnApply")
        page.wait_for_selector("#dlgConfirm[open]")
        assert "главный сервер ещё не настроен" in page.inner_text("#confirmText")
        page.keyboard.press("Escape")
        assert page.locator("#routeMap svg .rm-line.idle").count() >= 2
        page.set_viewport_size({"width": 390, "height": 800})  # phones get the vertical map
        page.wait_for_function("document.querySelector('#routeMap svg').viewBox.baseVal.width === 360")
        # nothing on a phone may make the page wider than the screen (the header once did, and every dialog got cut)
        assert page.evaluate("document.documentElement.scrollWidth - innerWidth") <= 0
        page.set_viewport_size({"width": 1100, "height": 800})
        # the brand fonts come from the app itself, Cyrillic included (a missing file rejects the load)
        loaded = page.evaluate("""Promise.all([document.fonts.load("16px 'Inter Tight'", 'Серверы UK'),
                                             document.fonts.load("12px 'JetBrains Mono'", '16 мс')])
                                  .then(r => r.map(faces => faces.length))""")
        assert loaded == [2, 2], loaded  # latin and cyrillic faces of each
        # country flags come from the app too: Windows has none of its own
        assert page.evaluate("""document.fonts.load("26px 'Twemoji Country Flags'", '🇬🇧🇩🇪').then(f => f.length)""") == 1
        for tab in ("users", "inbounds", "panels", "backups", "stats", "help", "servers"):
            page.click(f".tab[data-tab={tab}]")
            assert page.locator(f"section[data-pane={tab}]").is_visible(), tab

        # dialogs that need no server: versions, add server, add user, the job history
        page.click("#appVer")
        page.wait_for_selector("#dlgVersions[open]")
        page.keyboard.press("Escape")
        page.click("#btnAddNode")
        page.wait_for_selector("#dlgNode[open]")
        page.keyboard.press("Escape")
        page.click(".tab[data-tab=users]")
        page.click("#btnAddUser")
        page.wait_for_selector("#dlgUser[open]")
        page.keyboard.press("Escape")
        page.evaluate("document.getElementById('drawer').classList.remove('hidden'); openHistory()")
        page.wait_for_selector("#jobhist:not(.hidden)")
        assert "Операций пока не было" in page.inner_text("#jobhist")

        # «Support» is offered where the other subscription settings are
        page.evaluate("renderDomains(); document.getElementById('dlgDomains').showModal()")
        assert "Поддержка" in page.inner_text("#domRows")
        page.keyboard.press("Escape")
        assert page.evaluate("shortName('Main-x')") == "Main-x"  # fewer than three users: names as they are

        # a new user's invitation: the link and what to do with it, ready for a messenger
        assert page.evaluate("inviteText('https://x.example/s/abc').includes('https://x.example/s/abc')")
        page.evaluate("openInvite('alice', 'https://x.example/s/abc', true)")
        page.wait_for_selector("#dlgInvite[open]")
        assert "alice" in page.inner_text("#invTitle") and "Установите приложение" in page.inner_text("#invText")
        page.keyboard.press("Escape")

        # quick search: Ctrl+K, Cyrillic finds a Latin name, Enter runs the action
        page.keyboard.press("Control+k")
        page.wait_for_selector("#dlgCmd[open]")
        page.fill("#palInput", "domeny")  # typed in Latin, found in Cyrillic (users need live data: none here)
        assert "Домены и адреса" in page.inner_text("#palList")
        page.fill("#palInput", "тема")
        page.keyboard.press("Enter")
        assert page.evaluate("document.documentElement.dataset.theme") == "light"  # auto → light
        page.click("#themeBtn")
        assert page.evaluate("document.documentElement.dataset.theme") == "dark"
        page.click("#themeBtn")
        assert page.evaluate("document.documentElement.dataset.theme") is None  # back to the system's

        # the address book of the page and the server agree (a mistyped name would 404 here)
        assert page.evaluate("typeof renderDomains === 'function' && typeof attentionOf === 'function'")
        browser.close()
    assert not errors, "\n".join(errors)


def test_first_run_goes_step_by_step_and_draws_the_network(tmp_path):
    errors = []
    with program(tmp_path) as url:  # nothing set up yet
        with playwright.sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1100, "height": 800})
            page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
            page.goto(url)
            page.wait_for_selector("#setup:not(.hidden)")
            assert page.locator("#setupMap .rm-box.master.ghost").count() == 1  # drawn before anything is typed
            page.check("#setupRoles input[value=vpn]")
            page.click("[data-step='1'] [data-next]")
            page.fill("#s_host", "198.51.100.7")
            assert "198.51.100.7" in page.inner_text("#setupMap")
            page.click("[data-step='2'] [data-next]")  # no SSH password yet: stays
            assert page.get_attribute("[data-step='2']", "class").split().count("active") == 1
            page.fill("[data-step='2'] [name=sshPassword]", "secret")
            page.click("[data-step='2'] [data-next]")
            assert "active" in page.get_attribute("[data-step='3']", "class")
            assert page.inner_text("[data-step='1'] .sum") == "сам VPN"
            browser.close()
    assert not errors, "\n".join(errors)


USER = {"enabled": True, "comment": "", "up": 1, "down": 2, "used": 3, "quota": 0, "expiry": 0, "lastOnline": 0,
        "lastSubFetch": 0, "limitDevices": 0, "limitIp": 0, "devices": 0, "ips": 0, "servers": [], "over": False,
        "deviceList": [], "ipList": []}


def test_saving_the_user_card_shows_progress_and_the_result(page_url):
    """«Save» takes a few seconds on real servers: the button must say it is saving (and not take a second press),
    then «Сохранено» — never a button that seems to do nothing while the change goes through."""
    import json
    errors, edits = [], []
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1100, "height": 800})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))

        def user(route):
            route.fulfill(json=USER)

        held = []

        def edit(route):  # held until the test lets it go: the main server is reached over SSH, it takes seconds
            edits.append(json.loads(route.request.post_data or "{}"))
            held.append(route)
        page.route("**/api/user?*", user)
        page.route("**/api/user/edit", edit)
        page.goto(page_url)
        page.wait_for_function("typeof overview !== 'undefined' && overview && overview.configured")
        page.evaluate("showTab('users'); openUserInfo('alice')")
        page.wait_for_selector("#uiBody form.uform")
        page.fill("#uiBody form.uform [name=comment]", "работа")
        save = page.locator("#uiBody form.uform button[type=submit]")
        save.click()
        page.wait_for_function("[...document.querySelectorAll('#uiBody form.uform button[type=submit]')].some(b => b.disabled && b.textContent.includes('Сохраняю'))")
        page.evaluate("document.querySelector('#uiBody form.uform').requestSubmit()")  # a second press while saving
        page.wait_for_timeout(300)
        assert len(edits) == 1 and edits[0]["comment"] == "работа"  # ...does nothing
        held[0].fulfill(json={"ok": True, "user": dict(USER, comment="работа")})
        page.wait_for_function("document.body.innerText.includes('Сохранено')", timeout=10000)
        assert len(edits) == 1
        assert page.locator("#uiBody form.uform [name=comment]").input_value() == "работа"
        browser.close()
    assert not errors, errors


def test_direct_sites_dialog_shows_sets_with_their_contents_and_saves_new_and_edited_ones(page_url):
    """«Сайты напрямую»: what goes direct now and where; a set shows what is in it, can be edited, a new one made."""
    import json
    errors, sent = [], []
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1100, "height": 800})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))

        def save(route):
            sent.append(json.loads(route.request.post_data or "{}"))
            route.fulfill(json={"ok": True})
        page.route("**/api/routing/direct", save)
        page.goto(page_url)
        page.wait_for_function("typeof overview !== 'undefined' && overview && overview.configured")
        page.evaluate("showTab('servers'); openDirect()")
        page.wait_for_selector("#dlgDirect[open]")
        text = page.inner_text("#dlgDirect")
        assert "Сейчас напрямую" in text and "Happ и INCY" in text and "Steam" in text and "CS2" in text
        # what is in a set: its «Состав»
        sets = page.locator("#directPresets .dset")
        sets.nth(0).locator("button").click()
        page.wait_for_selector("#dlgDirectSet[open]")
        assert "steampowered.com" in page.input_value("#ds_entries")
        page.fill("#ds_entries", page.input_value("#ds_entries") + "\nsteamdeck.com")
        page.click("#directSetForm button[type=submit]")
        # a new set of one's own
        page.click("#dsNew")
        page.fill("#ds_name", "Банк")
        page.fill("#ds_entries", "bank.example.com")
        page.click("#directSetForm button[type=submit]")
        assert "Банк" in page.inner_text("#directPresets")
        page.fill("#direct_custom", "10.1.0.0/16")
        page.click("#directForm button[type=submit]")
        page.wait_for_timeout(500)
        assert len(sent) == 1
        by_name = {x["name"]: x for x in sent[0]["sets"]}
        assert set(by_name) == {"Steam", "Банк"}  # CS2 untouched and off: not stored
        steam = by_name["Steam"]
        assert steam["enabled"] and steam["entries"][-1] == "steamdeck.com" and len(steam["entries"]) == 10
        assert by_name["Банк"] == {"name": "Банк", "note": "", "enabled": True, "entries": ["bank.example.com"]}
        assert sent[0]["entries"] == ["10.1.0.0/16"]
        browser.close()
    assert not errors, errors


def test_an_unlimited_user_is_not_renewed_into_a_one_month_term(page_url):
    """«+1 мес» on a user without an end date would cut «бессрочно» down to a month: the card offers no renewal then,
    and does for a user with a date; a space typed in a new user's name becomes a dash."""
    errors = []
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1100, "height": 800})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
        expiry = {"v": 0}
        page.route("**/api/user?*", lambda route: route.fulfill(json=dict(USER, expiry=expiry["v"])))
        page.goto(page_url)
        page.wait_for_function("typeof overview !== 'undefined' && overview && overview.configured")
        page.evaluate("showTab('users'); openUserInfo('alice')")
        page.wait_for_selector("#uiBody .quick")
        assert "Бессрочно" in page.inner_text("#uiBody .quick") and page.locator("#uiBody .quick button").count() == 0
        expiry["v"] = 4_000_000_000_000
        page.evaluate("document.getElementById('dlgUserInfo').close(); openUserInfo('alice')")
        page.wait_for_selector("#uiBody .quick button")
        assert page.locator("#uiBody .quick button").count() == 3
        page.evaluate("document.getElementById('dlgUserInfo').close(); document.getElementById('btnAddUser').click()")
        page.type("#u_name", "Маша телефон")
        assert page.input_value("#u_name") == "Маша-телефон"
        browser.close()
    assert not errors, errors


def test_telegram_dialog_connects_a_bot_then_saves_the_recipient_and_fits_a_phone(page_url):
    """«Уведомления в Telegram»: the token first; with a bot, the settings with the /id hint — and on a phone the
    buttons at the bottom stay on screen (the shared header above two forms once pushed them out)."""
    import json
    errors, sent = [], []
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 375, "height": 700})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))

        def post(route):
            sent.append((route.request.url.split("/api/")[1], json.loads(route.request.post_data or "{}")))
            route.fulfill(json={"ok": True})
        page.route("**/api/notify/**", post)
        page.goto(page_url)
        page.wait_for_function("typeof overview !== 'undefined' && overview && overview.configured")
        page.evaluate("pollJob = async () => {}; refresh = async () => {}; showTab('servers'); openTelegram()")
        page.wait_for_selector("#tgConnectForm:not(.hidden)")
        assert "BotFather" in page.inner_text("#dlgTelegram")
        page.fill("#tg_token", "123456789:" + "A" * 35)
        page.click("#tgConnectForm button[type=submit]")
        page.wait_for_timeout(300)
        assert sent[-1][0] == "notify/telegram/connect" and sent[-1][1]["token"].startswith("123456789:")
        page.evaluate("""document.getElementById('dlgTelegram').close();
          overview.master.telegram = {enabled: true, chat_id: '', events: ['servers', 'cascades', 'load'], report: 'daily',
            backup: false, expire_days: 3, traffic_gb: 1, bot: 'fleet_test_bot', connected: true}; openTelegram()""")
        page.wait_for_selector("#tgForm:not(.hidden)")
        assert "/id" in page.inner_text("#tgNeedId") and page.is_disabled("#tgTest")
        bottom = page.evaluate("document.querySelector('#tgForm .dlg-f').getBoundingClientRect().bottom")
        assert bottom <= 700, bottom
        page.fill("#tg_chat", "123456789, -1001234567890")
        page.check("#tgForm input[name=ev][value=logins]")
        page.click("#tgForm button[type=submit]")
        page.wait_for_timeout(300)
        url, body = sent[-1]
        assert url == "notify/telegram" and body["chat_id"] == "123456789,-1001234567890"
        assert body["events"] == ["servers", "cascades", "load", "logins"]
        browser.close()
    assert not errors, errors


def test_announcement_dialog_counts_characters_and_sends_the_text(page_url):
    """«Объявление в приложениях»: opened from the subscription settings, counts up to 200 and sends the text."""
    import json
    errors, sent = [], []
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1100, "height": 800})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))

        def post(route):
            sent.append(json.loads(route.request.post_data or "{}"))
            route.fulfill(json={"ok": True})
        page.route("**/api/master/announce", post)
        page.goto(page_url)
        page.wait_for_function("typeof overview !== 'undefined' && overview && overview.configured")
        page.evaluate("pollJob = async () => {}; refresh = async () => {}; showTab('servers'); openAnnounce()")
        page.wait_for_selector("#dlgAnnounce[open]")
        page.fill("#announce_text", "В субботу с 10 до 12 — плановые работы")
        assert page.inner_text("#announceCount") == "38"
        page.click("#announceForm button[type=submit]")
        page.wait_for_timeout(300)
        assert sent == [{"text": "В субботу с 10 до 12 — плановые работы"}]
        browser.close()
    assert not errors, errors


def test_the_user_card_sets_a_monthly_traffic_reset(page_url):
    """«Сброс трафика»: the day field appears only for «каждый месяц», and both go out with «Сохранить»."""
    import json
    errors, sent = [], []
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1100, "height": 800})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
        page.route("**/api/user?*", lambda route: route.fulfill(json=dict(USER, expiry=0)))

        def save(route):
            sent.append(json.loads(route.request.post_data or "{}"))
            route.fulfill(json={"ok": True, "user": dict(USER, trafficReset="monthly", trafficResetDay=15)})
        page.route("**/api/user/edit", save)
        page.goto(page_url)
        page.wait_for_function("typeof overview !== 'undefined' && overview && overview.configured")
        page.evaluate("showTab('users'); openUserInfo('alice')")
        page.wait_for_selector("#uiBody select[name=trafficReset]")
        assert page.input_value("#uiBody select[name=trafficReset]") == "never"
        assert not page.is_visible("#uiBody input[name=trafficResetDay]")
        page.select_option("#uiBody select[name=trafficReset]", "monthly")
        assert page.is_visible("#uiBody input[name=trafficResetDay]")
        page.fill("#uiBody input[name=trafficResetDay]", "15")
        page.click("#uiBody .uform button[type=submit]")
        page.wait_for_timeout(500)
        assert sent and sent[-1]["trafficReset"] == "monthly" and str(sent[-1]["trafficResetDay"]) == "15"
        browser.close()
    assert not errors, errors


def test_server_rent_shows_on_the_card_and_in_attention_and_saves(page_url):
    """«Оплата сервера»: a rent ending in 3 days is on the node's card and in «Требует внимания»; the dialog saves."""
    import json
    errors, sent = [], []
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1100, "height": 800})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))

        def save(route):
            sent.append(json.loads(route.request.post_data or "{}"))
            route.fulfill(json={"ok": True, "paidUntil": "2027-01-06"})
        page.route("**/api/server/billing", save)
        page.goto(page_url)
        page.wait_for_function("typeof overview !== 'undefined' && overview && overview.configured")
        page.evaluate("""refresh = async () => {}; showTab('servers');
          overview.nodes[0].billing = {paidUntil: '2026-12-06', months: 1, note: 'Aeza', days: 3}; renderServers();
          openBilling(overview.nodes[0])""")
        page.wait_for_selector("#dlgBilling[open]")
        assert page.input_value("#b_until") == "2026-12-06" and "3 дня" in page.inner_text("#billingPaidBox")
        page.click("#billingPaid")
        page.wait_for_timeout(300)
        assert sent[-1] == {"name": "de", "paid": True}
        page.evaluate("openBilling(overview.master)")
        page.fill("#b_until", "2027-03-01")
        page.select_option("#b_months", "3")
        page.click("#billingForm button[type=submit]")
        page.wait_for_timeout(300)
        assert sent[-1] == {"name": "ru", "paidUntil": "2027-03-01", "months": 3, "note": ""}
        assert "оплачен до" in page.inner_text("article.card[data-node=de]")
        browser.close()
    assert not errors, errors


def test_groups_dialog_makes_a_group_and_the_card_takes_its_limits(page_url):
    """«Группы»: a new group with one server and limits; in the user card choosing it fills the limits and sends the group."""
    import json
    errors, sent = [], {}
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1100, "height": 800})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))

        def post(route):
            sent[route.request.url.split("/api/")[1]] = json.loads(route.request.post_data or "{}")
            route.fulfill(json={"ok": True, "user": USER})
        page.route("**/api/groups", post)
        page.route("**/api/user/edit", post)
        page.route("**/api/user?*", lambda route: route.fulfill(json=USER))
        page.goto(page_url)
        page.wait_for_function("typeof overview !== 'undefined' && overview && overview.configured")
        page.evaluate("pollJob = async () => {}; refresh = async () => {}; showTab('users')")
        page.click("#btnGroups")
        page.wait_for_selector("#dlgGroups[open]")
        page.click("#groupNew")
        page.fill("#g_name", "Друзья")
        page.check("#g_servers input[value=de]")
        page.fill("#g_gb", "50")
        page.select_option("#g_reset", "monthly")
        page.click("#groupOk")
        assert "50 ГБ в месяц" in page.inner_text("#groupRows")
        page.click("#groupsForm button[type=submit]")
        page.wait_for_timeout(300)
        g = sent["groups"]["groups"][0]
        assert (g["name"], g["servers"], g["total_gb"], g["traffic_reset"]) == ("Друзья", ["de"], 50, "monthly")
        page.evaluate("""document.getElementById('dlgGroups').close(); overview.groups = [{name: 'Друзья', servers: ['de'],
          total_gb: 50, traffic_reset: 'monthly', reset_day: 1, devices: 3, ips: 0}]; openUserInfo('alice')""")
        page.wait_for_selector("#uiBody select[name=group]")
        page.select_option("#uiBody select[name=group]", "Друзья")
        assert page.input_value("#uiBody input[name=totalGb]") == "50" and page.input_value("#uiBody input[name=devices]") == "3"
        page.click("#uiBody .uform button[type=submit]")
        page.wait_for_timeout(300)
        assert sent["user/edit"]["group"] == "Друзья" and sent["user/edit"]["trafficReset"] == "monthly"
        browser.close()
    assert not errors, errors


def test_a_broken_way_to_a_server_is_loud_on_the_map_and_said_in_words(page_url):
    """RU → server down while the server itself and the direct way work: a red solid line with a pill naming the
    way, the server's box amber («partly»), and a line above the map saying which way, since when, what to do."""
    errors = []
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1100, "height": 800})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
        page.goto(page_url)
        page.wait_for_function("typeof overview !== 'undefined' && overview && overview.configured")
        page.wait_for_function("typeof live !== 'undefined' && live && live.ready === false")  # the page's own load is done
        page.evaluate("""() => {
          const now = Math.floor(Date.now() / 1000);
          liveAt = Date.now();  // no background refresh over the test's data
          live = { ready: true, nodes: { de: { status: 'online', latency: 40, cpu: 3 } }, users: {}, online: [], lastOnline: {},
                   master: { xray: 'running', cpu: 5, mem: 30 }, warp: {},
                   routes: { master: { vpn: false, warp: false }, nodes: { de: { cascade: true, direct: true, warp: false } } },
                   rtt: { master: 7, nodes: { de: 230 }, fromMaster: { other: 5 }, vpn: false },
                   downSince: { 'ru:de': now - 25 * 60 } };
          renderMap();
        }""")
        alert = page.inner_text("#routeMap .rm-alert")
        assert "нет связи" in alert and "25 мин" in alert and "Перенастроить" in alert and "напрямую работает" in alert
        assert page.locator("#routeMap .rm-box.part").count() == 1
        assert page.locator("#routeMap .rm-line.down").count() == 1
        pills = page.locator("#routeMap .rm-pill.down text").all_text_contents()
        assert any(t.startswith("✕ через") for t in pills)
        # the direct way is slow (230 ms): amber, not «working» green
        assert page.locator("#routeMap .rm-pill.slow").count() == 1
        assert "✕ 25 мин" in page.text_content("#routeMap .rm-box.part")
        page.set_viewport_size({"width": 390, "height": 800})  # the phone map says the same
        page.wait_for_function("document.querySelector('#routeMap svg').viewBox.baseVal.width === 360")
        assert "25 мин" in page.text_content("#routeMap svg") and page.locator("#routeMap .rm-alert").count() == 1
        browser.close()
    assert not errors, errors


# the page's own first loading is over: its late answer would replace the data that a test puts in
LOADED = "typeof overview !== 'undefined' && overview && overview.configured && live && !liveLoading"
LIVE = """
  overview.master.prepared = true; overview.nodes = ['de', 'uk', 'nl'].map((n) => ({...overview.nodes[0], name: n, display: n}));
  live = {ready: true, users: {alice: 'https://x.example/s/a', boris: 'https://x.example/s/b'}, online: ['alice'], lastOnline: {},
    master: {xray: 'running', cpu: 1, mem: 2}, nodes: Object.fromEntries(['de', 'uk', 'nl'].map((n) => [n, {status: 'online'}])),
    rtt: {master: 5, fromMaster: {de: 41, uk: 30, nl: 50}, nodes: {de: 38, uk: 33, nl: 52}}};
  loadLive = async () => {}; renderServers(); renderUsers();
"""


def test_the_page_works_from_the_keyboard(page_url):
    """A user's card and a server's history open with Enter, a background refresh keeps the place, a closed menu gives the
    focus back to its button, and every dialog has a name for a screen reader."""
    errors = []
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
        page.route("**/api/user?*", lambda route: route.fulfill(json=USER))
        page.goto(page_url)
        page.wait_for_function(LOADED)
        page.evaluate(LIVE)
        focused = "document.activeElement.dataset.key || document.activeElement.id"

        page.focus("#routeMap [data-key=uk]")
        page.evaluate("renderServers()")
        assert page.evaluate(focused) == "uk"
        page.keyboard.press("Enter")
        page.wait_for_selector("#dlgRoute[open]")
        page.keyboard.press("Escape")

        page.focus("#btnFleetMenu")
        page.keyboard.press("Enter")
        page.keyboard.press("ArrowDown")
        assert page.evaluate("document.activeElement === document.querySelectorAll('#fleetMenu button')[1]")
        assert page.get_attribute("#btnFleetMenu", "aria-expanded") == "true"
        page.keyboard.press("Escape")
        assert page.evaluate(focused) == "btnFleetMenu" and page.get_attribute("#btnFleetMenu", "aria-expanded") == "false"

        page.click(".tab[data-tab=users]")
        page.focus("#userRows [data-key='open boris']")
        page.evaluate("renderUsers()")
        assert page.evaluate(focused) == "open boris"
        page.keyboard.press("Enter")
        page.wait_for_selector("#dlgUserInfo[open]")
        assert page.inner_text("#uiName") == "boris"

        unnamed = page.evaluate("""[...document.querySelectorAll('dialog')].filter((d) => !d.getAttribute('aria-label')
          && !document.getElementById(d.getAttribute('aria-labelledby'))).map((d) => d.id)""")
        assert unnamed == []
        browser.close()
    assert not errors, errors


def test_direct_lines_make_no_loop_and_the_delay_table_stays_as_left(page_url):
    """With three servers the direct line to their column once ran back on itself; the table of delays is folded."""
    errors = []
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
        page.goto(page_url)
        page.wait_for_function(LOADED)
        # with letter-spacing WebKit (the macOS app) draws a flag in SVG as two cut letters
        spaced = page.evaluate(LIVE + """[...document.querySelectorAll('#routeMap svg text, #routeMap svg tspan')]
            .filter((t) => !['normal', '0px'].includes(getComputedStyle(t).letterSpacing)).map((t) => t.textContent)""")
        assert spaced == [], spaced
        for count in (1, 2, 3):
            page.evaluate(LIVE + f"overview.nodes = overview.nodes.slice(0, {count}); renderServers();")
            back = page.evaluate("""[...document.querySelectorAll('#routeMap path.direct')].map((p) => {
              let x = -1, back = 0; const all = p.getTotalLength();
              for (let i = 0; i <= 200; i++) { const at = p.getPointAtLength(all * i / 200).x; back = Math.max(back, x - at); x = at; }
              return back; })""")
            assert back and max(back) < 0.5, (count, back)
        assert not page.is_visible("#routeMap .rdelay-row")
        page.click("#routeMap .rdelay summary")
        page.wait_for_function("localStorage.getItem('xf-delays') === '1'")
        page.evaluate("renderServers()")
        assert page.locator("#routeMap .rdelay-row:visible").count() == 3
        above = page.evaluate("$('attention').compareDocumentPosition($('routeMap')) & Node.DOCUMENT_POSITION_FOLLOWING")
        assert above
        browser.close()
    assert not errors, errors
