// Drives the local web console in a real browser against the running lab:
//   ip netns exec NS node e2e/console.mjs WHO URL OUTDIR
// Exits with an error when something is not as expected.
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
const { chromium } = createRequire(process.env.PLAYWRIGHT || "/opt/node-tools/node_modules/playwright/")("playwright");

const [who, url, out] = process.argv.slice(2);
const pass = readFileSync(process.env.PASSFILE, "utf8").trim();
const b = await chromium.launch();
const p = await b.newPage({ viewport: { width: 1200, height: 820 } });
const errors = [];
p.on("console", (m) => m.type() === "error" && errors.push(m.text()));
p.on("pageerror", (e) => errors.push(String(e)));
p.setDefaultTimeout(8000);
const ok = (s) => console.log("pass  " + s);
const tab = (t) => p.getByRole("tab", { name: t }).click();
const shot = async (n) => {
  assert.ok(!(await p.locator("body").innerText()).includes("[object"), "broken text on " + n);
  await p.screenshot({ path: `${out}/console-${n}.png` });
};

const origin = new URL(url).origin;
assert.equal((await fetch(origin + "/api/state")).status, 401);
ok("without the token the page's API refuses");
await p.goto(url);
assert.ok(!p.url().includes("#"), "token stays in the address bar");

if (who === "bob") {
  await p.getByText("need").first().waitFor();
  await shot("requests");
  await p.getByRole("button", { name: "Approve" }).first().click();
  const d = p.getByRole("dialog");
  await d.getByLabel("Approval passphrase").fill("wrong");
  await d.getByRole("button", { name: "Approve" }).click();
  await d.getByText("does not open your approval key").waitFor();
  ok("a wrong passphrase is refused in the dialog");
  await d.getByLabel("Approval passphrase").fill(pass);
  await shot("approve");
  await d.getByRole("button", { name: "Approve" }).click();
  await d.waitFor({ state: "hidden" });
  await p.getByRole("cell", { name: "approved", exact: true }).first().waitFor();
  ok("bob approves in the browser");
  await tab("Network");
  await p.getByText("this device", { exact: true }).waitFor();
  await shot("network");
  await tab("Audit");
  await p.getByText("The log is intact").waitFor();
  await shot("audit");
  await p.getByRole("button", { name: "Replay" }).first().click();
  await d.getByLabel("Auditor passphrase").fill(pass);
  await d.getByRole("button", { name: "Open" }).click();
  await d.getByText("matches the signed audit log").waitFor();
  await shot("replay");
  ok("bob replays a recording in the browser");
  await d.getByRole("button", { name: "Close" }).click();
  await p.emulateMedia({ colorScheme: "dark" });
  await p.setViewportSize({ width: 390, height: 780 });
  await tab("Requests");
  await shot("phone-dark");
  assert.ok(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth), "page scrolls sideways");
} else {
  await tab("Audit");
  await p.getByText("Only auditors").waitFor();
  ok("alice sees no audit log");
  await tab("Access");
  await p.getByText("orders-db", { exact: true }).waitFor();
  await shot("access");
  await tab("Agents");
  const d = p.getByRole("dialog");
  const card = p.getByRole("article").filter({ hasText: "scratch-bot" });
  await card.getByRole("button", { name: "Give a task" }).click();
  await d.getByLabel("Purpose").fill("Look into ticket 1");
  await d.getByLabel("tickets", { exact: true }).check();
  await d.getByLabel("Approval passphrase").fill(pass);
  await shot("task");
  await d.getByRole("button", { name: "Sign task" }).click();
  await card.getByText("may act").waitFor();
  await shot("agents");
  ok("alice gives her agent a task in the browser");
  await card.getByRole("button", { name: "Stop agent" }).click();
  await d.getByLabel("Reason").fill("console test");
  await d.getByLabel("Approval passphrase").fill(pass);
  await d.getByRole("button", { name: "Stop agent" }).click();
  await card.getByText(/revoked/).waitFor();
  ok("alice stops her agent in the browser");
}
const real = errors.filter((e) => !/422/.test(e)); // the refused passphrase
assert.deepEqual(real, []);
ok("no errors and no policy violations in the browser");
await b.close();
