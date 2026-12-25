// SPDX-License-Identifier: GPL-2.0-only
const { chromium } = require("playwright");
const { execFileSync, spawn } = require("node:child_process");
const fs = require("node:fs");
(async () => {
  const base = fs.mkdtempSync(require("node:os").tmpdir() + "/horus-browser-");
  const env = { ...process.env, HORUS_ROOT: base, WARD_CRED: base + "/keys" };
  const args = ["-I", "scripts/horus.py", "--port", "18473", "--org", "lab"];
  const call = (...a) =>
    execFileSync("python3", args.concat(a), {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
  call("init", "--mode", "demo");
  const srv = spawn("python3", args.concat(["serve"]), { env });
  const ready = new Promise((resolve, reject) => {
    srv.stdout.once("data", resolve);
    srv.once("exit", () => reject(Error("Ward failed to start")));
  });
  try {
    await ready;
    const b = await chromium.launch({ executablePath: process.env.CHROMIUM });
    try {
      const page = await b.newPage({ viewport: { width: 1440, height: 1050 } });
      const errors = [];
      page.on("pageerror", (e) => errors.push(e.message));
      page.setDefaultTimeout(8000);
      const click = async (s) => {
        await page.waitForFunction(() => !busy);
        await page
          .locator('[data-act="' + s + '"]')
          .first()
          .click();
        await page.waitForFunction(() => !busy);
      };
      await page.goto("http://127.0.0.1:18473/");
      const snap = async (name) => {
        if (process.env.WARD_SCREENSHOT)
          await page.screenshot({
            path: require("node:path").join(
              require("node:path").dirname(process.env.WARD_SCREENSHOT),
              name + ".png",
            ),
          });
      };
      await page.evaluate(async () => {
        await document.fonts.ready;
        for (const family of [
          "Inter",
          "Cormorant Garamond",
          "JetBrains Mono",
        ]) {
          if (!(await document.fonts.load('400 18px "' + family + '"')).length)
            throw Error("Missing font " + family);
        }
        if (document.querySelector(".brand .logo").naturalWidth !== 128)
          throw Error("Missing Ormus mark");
      });
      await snap("login");
      await click("pair");
      for (const width of [320, 390, 1280]) {
        await page.setViewportSize({ width, height: 860 });
        if (
          await page.evaluate(
            () => document.documentElement.scrollWidth > innerWidth,
          )
        )
          throw Error("Pairing overflow");
      }
      await page.evaluate(() => document.fonts.ready);
      if (process.env.WARD_SCREENSHOT) {
        const command = page.locator(".connect code");
        const original = await command.textContent();
        await command.evaluate((el) => {
          el.textContent = el.textContent.replace(
            /[a-f0-9]{10}$/,
            "[code hidden]",
          );
        });
        await snap("pairing");
        await command.evaluate((el, value) => {
          el.textContent = value;
        }, original);
      }
      await page.setViewportSize({ width: 1440, height: 1080 });
      const code = (await page.locator("code").innerText()).split(" ").pop();
      call("pair", code);
      await page
        .getByRole("heading", { name: "3 cases need review" })
        .waitFor();
      await snap("overview");
      await page.setViewportSize({ width: 390, height: 844 });
      await snap("mobile");
      await click("open-2");
      await page
        .locator(".detail h2")
        .filter({ hasText: "Release digest" })
        .waitFor();
      await page.setViewportSize({ width: 1440, height: 1050 });
      await page.goto("http://127.0.0.1:18473/#case/lab/5/1");
      await page.getByText(/Case changed since/).waitFor();
      await page
        .locator(".detail h2")
        .filter({ hasText: "Possible kernel" })
        .waitFor();
      await page.evaluate(() => {
        window.scrollTo(0, 0);
        document.getElementById("toast").hidden = true;
      });
      if (process.env.WARD_SCREENSHOT)
        await page.screenshot({ path: process.env.WARD_SCREENSHOT });
      for (const width of [1440, 1000, 768, 390, 320]) {
        await page.setViewportSize({ width, height: 900 });
        for (const v of [
          "overview",
          "coverage",
          "connections",
          "playbooks",
          "people",
          "history",
          "handled",
          "cases",
        ]) {
          await click("nav-" + v);
          await page.waitForSelector(
            'nav button.selected[data-act="nav-' + v + '"]',
          );
          const overflow = await page.evaluate(
            () => document.documentElement.scrollWidth > innerWidth,
          );
          if (overflow) throw Error("overflow " + v + width);
        }
      }
      await page.setViewportSize({ width: 1440, height: 1000 });
      await click("nav-overview");
      await click("show-Investigating");
      await page.waitForFunction(
        () => document.querySelectorAll(".case").length === 1,
      );
      await click("nav-connections");
      await snap("connections");
      await click("setup");
      await page.getByText(/grant assistant observer/).waitFor();
      await click("close");
      await page.evaluate(() => {
        window.pings = [];
        Object.defineProperty(window, "Notification", {
          configurable: true,
          value: class {
            static permission = "granted";
            static async requestPermission() {
              return "granted";
            }
            constructor(name, payload) {
              window.pings.push([name, payload.body]);
            }
            close() {}
          },
        });
        Object.defineProperty(document, "hidden", {
          value: true,
          configurable: true,
        });
      });
      await click("notify-urgent");
      await page.evaluate(() => {
        const one = board.cases.find((c) => c.id === 5);
        const low = board.cases.find((c) => c.id === 4);
        announce({ cases: [] }, { ...board, cases: [low] });
        announce(board, board);
        announce({ cases: [] }, { ...board, cases: [one, one] });
        if (
          JSON.stringify(window.pings) !==
          JSON.stringify([["Ward", "New activity needs review."]])
        )
          throw Error("Notification privacy or grouping");
        delete document.hidden;
      });
      await click("notify-off");
      await click("nav-cases");
      let finish;
      const release = new Promise((resolve) => {
        finish = resolve;
      });
      await page.route("**/api/assess", async (route) => {
        await release;
        await route.fulfill({ json: { ok: true } });
      });
      await click("assess");
      await page.getByText("Reviewing locally…").waitFor();
      await click("case-4");
      finish();
      await page.waitForFunction(() => !pendingReview);
      await page
        .locator(".detail h2")
        .filter({ hasText: "Integrity" })
        .waitFor();
      await click("case-2");
      await click("tab-Evidence");
      await page
        .getByText("Conflicting evidence", { exact: true })
        .first()
        .waitFor();
      await click("case-5");
      await click("ack");
      await page.getByText("Human owner acknowledged").waitFor();
      await click("resolve");
      await page.fill("dialog input", "OPS-11");
      await page.click("dialog button[type=submit]");
      await page.waitForFunction(
        () => document.querySelectorAll(".case").length === 3,
      );
      await click("nav-handled");
      await click("case-5");
      await click("reopen");
      await click("nav-cases");
      await click("case-5");
      await page.locator("#query").fill("desktop-01");
      await page.waitForFunction(
        () => document.querySelectorAll(".case").length === 1,
      );
      await click("nav-playbooks");
      await click("toggle");
      await page.click("dialog button[type=submit]");
      await page.getByText("Automation enabled", { exact: true }).waitFor();
      await click("nav-coverage");
      await click("edit-db-01");
      await page.fill("[name=project]", "vpn");
      await page.fill("[name=owner]", "ops");
      await page.click("dialog button[type=submit]");
      await page.getByText(/vpn · ops/).waitFor();
      await click("logout");
      await page.getByText("Sign in to Ward").waitFor();
      if (errors.length) throw Error(errors);
      console.log(
        "Browser passed: pairing, eight views, five widths, private pings, links, background review, decisions, verification, search, policy, assignment, logout",
      );
    } finally {
      await b.close();
    }
  } finally {
    srv.kill();
    fs.rmSync(base, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
