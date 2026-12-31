"""Optional end-to-end tests with Playwright and Chromium. Uses a disposable workspace."""
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request

from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / "bin" / ("qforge.exe" if os.name == "nt" else "qforge")
SAMPLE = ROOT / "examples" / "relay.txt"


def exercise(browser, origin, workspace):
    errors = []

    def login(role, mobile=False):
        page = browser.new_page(viewport={"width": 390, "height": 844} if mobile else {"width": 1360, "height": 850})
        page.set_default_timeout(6000)
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.goto(origin)
        page.locator("#credential").set_input_files(workspace / "tokens" / "atelier" / role)
        expect(page.locator("#token")).not_to_have_value("")
        page.locator("#access button").click()
        expect(page.locator("#role")).to_have_text(role)
        return page

    admin = login("admin")
    stale = login("admin", True)
    admin.locator('[data-tab="Verify"]').click()
    expect(admin.locator("#page")).to_contain_text("New project")
    admin.locator("#start").click()
    for name in ["a/b", "   ", "x" * 41, "___"]:
        admin.locator("#newName").fill(name)
        expect(admin.locator("#submit")).to_be_disabled()
        expect(admin.locator("#nameIssue")).not_to_be_empty()
    admin.locator("#newName").fill(" Relay LLM_Gateway ")
    expect(admin.locator("#preview")).to_contain_text("relay-llm-gateway")
    admin.locator("#submit").click()
    expect(admin.locator("#dialog")).to_be_hidden()
    expect(admin.locator("#page")).to_contain_text("relay-llm-gateway")
    print("PASS  first project and name preview")

    stale.locator("#start").click()
    stale.locator("#newName").fill("Relay.LLM.Gateway")
    with stale.expect_response("**/api/v1/create") as response:
        stale.locator("#submit").click()
    assert response.value.status == 409
    expect(stale.locator("#existing")).to_be_visible()
    expect(stale.locator("#submit")).to_be_disabled()
    stale.locator("#existing").click()
    expect(stale.locator("tr.highlight")).to_contain_text("relay-llm-gateway")
    assert stale.evaluate("document.documentElement.scrollWidth <= innerWidth")
    stale.locator("#start").click()
    stale.locator("#newName").fill("relay-llm-gateway")
    expect(stale.locator("#existing")).to_be_visible()
    stale.locator("#newName").fill("2027 Demo")
    expect(stale.locator("#preview")).to_contain_text("p-2027-demo")
    stale.locator("#submit").click()
    expect(stale.locator("#dialog")).to_be_hidden()
    expect(stale.locator("#page")).to_contain_text("p-2027-demo")
    print("PASS  duplicate handling, stale tab, mobile and numeric ID")

    developer = login("developer")
    project = developer.locator("tr").filter(has_text="relay-llm-gateway")
    for repeat in (False, True):
        project.locator('[data-op="propose"]').click()
        expect(developer.locator("#fields select")).to_have_value("relay-llm-gateway")
        developer.locator('[name="version"]').fill("v1 ")
        developer.locator('[name="artifact"]').set_input_files(SAMPLE)
        if not repeat:
            developer.locator('[name="version"]').fill("invalid tag")
            developer.locator("#submit").click()
            expect(developer.locator("#formError")).to_contain_text("Version must")
            developer.locator('[name="version"]').fill(" v1 ")
        developer.locator("#submit").click()
        if repeat:
            expect(developer.locator("#formError")).to_contain_text("already reserved")
        else:
            expect(developer.locator("#dialog")).to_be_hidden()
    print("PASS  project selection and release validation")

    approver = login("approver")
    approver.locator('[data-op="approve"]').click()
    approver.locator('[name="artifact"]').set_input_files(ROOT / "go.mod")
    approver.locator("#submit").click()
    expect(approver.locator("#formError")).to_contain_text("does not match")
    approver.locator('[name="artifact"]').set_input_files(SAMPLE)
    approver.locator("#submit").click()
    expect(approver.locator("#dialog")).to_be_hidden()
    with approver.expect_download() as bundle:
        approver.locator('[data-op="fetch"]').click()
    path = workspace.parent / "signed.qfs"
    bundle.value.save_as(path)
    auditor = login("auditor")
    auditor.locator('[data-tab="Verify"]').click()
    auditor.locator('[name="project"]').select_option("relay-llm-gateway")
    auditor.locator('[name="artifact"]').set_input_files(SAMPLE)
    auditor.locator('[name="bundle"]').set_input_files(path)
    auditor.locator('[name="version"]').fill("v1")
    auditor.locator("#verifyForm button").click()
    expect(auditor.locator("#verdict")).to_contain_text("Verified ·")
    auditor.locator('[data-tab="Audit"]').click()
    expect(auditor.locator("#page")).to_contain_text("check")
    print("PASS  review, signature download, live verification and audit")

    admin.locator("#reload").click()
    expect(admin.locator("#page")).to_contain_text("p-2027-demo")
    admin.locator('[data-tab="Keys"]').click()
    row = admin.locator("tr").filter(has_text="p-2027-demo")
    row.locator('[data-op="policy"]').click()
    admin.locator('[name="confirm"]').fill("p-2027-demo")
    admin.locator("#submit").click()
    expect(admin.locator("#formError")).to_contain_text("different signing policy")
    admin.locator('[name="policy"]').select_option("pqc")
    admin.locator("#submit").click()
    expect(admin.locator("#dialog")).to_be_hidden()
    expect(row.first).to_contain_text("PQC only")
    assert not errors, errors
    print("PASS  policy change and no uncaught page errors")


with tempfile.TemporaryDirectory() as folder, sync_playwright() as pw:
    workspace = Path(folder) / "test"
    env = {k: v for k, v in os.environ.items() if not k.startswith("QFORGE_")}
    env["QFORGE_HOME"] = str(workspace)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        addr = f"127.0.0.1:{sock.getsockname()[1]}"
    origin = "http://" + addr
    subprocess.run([EXE, "init"], check=True, env=env)
    server = subprocess.Popen([EXE, "serve", "-listen", addr], env=env)
    try:
        local = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for _ in range(100):
            try:
                with local.open(origin + "/healthz", timeout=1):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("startup timed out")
        browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM_PATH"))
        try:
            exercise(browser, origin, workspace)
        finally:
            browser.close()
    finally:
        server.terminate()
        server.wait(timeout=10)
