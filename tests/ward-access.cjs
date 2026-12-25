// SPDX-License-Identifier: GPL-2.0-only
const { chromium } = require("playwright");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert/strict");
(async () => {
  const root = fs.mkdtempSync(
    path.join(require("node:os").tmpdir(), "ward-sample-"),
  );
  const env = { ...process.env, HORUS_ROOT: root, WARD_CRED: root + "/keys" };
  const cli = ["-I", "scripts/horus.py", "--port", "18474"];
  const serve = (cmd) => spawn("python3", cli.concat(cmd), { env });
  const start = (s) =>
    new Promise((resolve, reject) => {
      s.stdout.once("data", resolve);
      s.once("exit", () => reject(Error("Server startup failed")));
    });
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM,
  });
  const server = serve(["sample"]);
  try {
    await start(server);
    const origin = "http://127.0.0.1:18474";
    const a = await browser.newPage(),
      b = await browser.newPage();
    for (const page of [a, b]) {
      page.setDefaultTimeout(5000);
      await page.goto(origin);
      await page
        .getByRole("heading", { name: "3 cases need review" })
        .waitFor();
    }
    await a.locator('[data-act="open-5"]').first().click();
    await a.locator('[data-act="ack"]').click();
    await a.getByText("Human owner acknowledged").waitFor();
    await a.reload();
    await a.getByRole("heading", { name: "2 cases need review" }).waitFor();
    await b.reload();
    await b.getByRole("heading", { name: "3 cases need review" }).waitFor();
    await b.getByText("Run alert drill").click();
    await b
      .locator(".detail h2")
      .filter({ hasText: "Service availability changed" })
      .waitFor();
    await b.waitForFunction(() => detail.case.count === 3);
    await a.locator('[data-act="logout"]').click();
    await a.getByText("Try Ward").waitFor();
    assert.deepEqual(fs.readdirSync(root), []);
    console.log("Isolated demo, drill, reload and logout passed.");
  } finally {
    server.kill();
    await browser.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
