import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, mkdir, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { chromium } from "playwright";

const root = await mkdtemp(path.join(tmpdir(), "faultweir-browser-"));
const evidence = process.env.FAULTWEIR_BROWSER_OUTPUT || path.resolve("artifacts/browser");
await mkdir(evidence, { recursive: true });
const bin = path.resolve(".venv/bin/faultweir");
const python = path.resolve(".venv/bin/python");
const db = path.join(root, "workspace.sqlite");
const tokens = Object.fromEntries(["investigator", "reviewer", "collector", "session_key"].map(
  (role) => [role, randomBytes(32).toString("hex")],
));
const env = { ...process.env, FAULTWEIR_INVESTIGATOR_TOKEN: tokens.investigator,
  FAULTWEIR_REVIEWER_TOKEN: tokens.reviewer, FAULTWEIR_COLLECTOR_TOKEN: tokens.collector,
  FAULTWEIR_SESSION_KEY: tokens.session_key };
const command = (binary, args) => {
  const work = spawnSync(binary, args, { env, encoding: "utf8", timeout: 25000 });
  assert.equal(work.status, 0, work.stderr);
  return work.stdout;
};
let server, browser;
try {
  command(bin, ["--db", db, "init"]);
  const socket = createServer();
  await new Promise((resolve) => socket.listen(0, "127.0.0.1", resolve));
  const port = socket.address().port;
  await new Promise((resolve) => socket.close(resolve));
  const host = `http://127.0.0.1:${port}`;
  server = spawn(bin, ["--db", db, "serve", "--port", String(port)], { env, stdio: "ignore" });
  for (let tries = 0; tries < 50; tries++) {
    try {
      const response = await fetch(`${host}/login`);
      if (response.ok) break;
    } catch { if (tries === 49) throw new Error("collector did not start"); }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  const benchmark = JSON.parse(command(python, ["-m", "scripts.lab", "--db", db, "--port", String(port),
    "--output", path.join(evidence, "native-laboratory.json")]));
  assert.equal(benchmark.measurements.supported_expected_hypotheses, 5);
  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ bypassCSP: true, viewport: { width: 1400, height: 960 } });
  let checked = 0;
  const audit = async () => {
    await page.addScriptTag({ path: "node_modules/axe-core/axe.min.js" });
    const codes = await page.evaluate(async () => (await axe.run({
      runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21aa"] },
    })).violations.map((entry) => ({ id: entry.id, nodes: entry.nodes.map((node) => node.target) })));
    assert.deepEqual(codes, []);
    checked++;
  };
  const login = async (role) => {
    await page.goto(`${host}/login`);
    await page.getByLabel("Role").selectOption(role);
    await page.getByLabel("Access token").fill(tokens[role]);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByRole("heading", { name: "Incident desk" }).waitFor();
  };
  await login("investigator");
  await page.goto(`${host}/scans/${benchmark.scan}`);
  await page.getByRole("heading", { name: "Incident windows" }).waitFor();
  await audit();
  await page.screenshot({ path: path.join(evidence, "capture.png"), fullPage: true });
  await page.getByRole("button", { name: "Replay capture" }).click();
  await page.getByRole("status").getByText("Replay matched the captured evidence.").waitFor();
  await page.getByRole("link", { name: "fulfillment /quote" }).first().click();
  const incidentUrl = page.url();
  await page.getByRole("heading", { name: "Downstream availability loss" }).waitFor();
  await page.getByRole("link", { name: /^Trace / }).first().click();
  await page.getByRole("heading", { name: "Trace inspection" }).waitFor();
  await page.getByRole("cell", { name: "pricing", exact: true }).waitFor();
  await page.goto(incidentUrl);
  await audit();
  await page.screenshot({ path: path.join(evidence, "investigation.png"), fullPage: false });
  await page.getByLabel("Runbook").selectOption("dependency-outage");
  await page.getByLabel("Action proposal").fill("Inspect pricing readiness and compare the affected request traces.");
  await page.getByRole("button", { name: "Submit proposal" }).click();
  await page.getByLabel("Impact").fill("Quote requests returned dependency errors.");
  await page.getByLabel("Follow-up").fill("Add pricing failure and recovery tests.");
  await page.getByRole("button", { name: "Save review notes" }).click();
  await page.getByRole("button", { name: "Sign out" }).click();
  await login("reviewer");
  await page.goto(incidentUrl);
  await page.getByLabel("Rationale").fill("The dependency spans show errors in the affected request traces.");
  await page.getByRole("button", { name: "Record decision" }).click();
  await page.getByText("APPROVE", { exact: true }).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390);
  await audit();
  await page.screenshot({ path: path.join(evidence, "compact.png"), fullPage: false });
  const response = await page.request.get(incidentUrl + "/export");
  assert.equal(response.status(), 200);
  const report = await response.json();
  assert.equal(report.proposals[0].decision, "approve");
  assert.equal(report.notes.length, 1);
  console.log(JSON.stringify({ axe_views: checked, ...benchmark.measurements }));
} finally {
  if (browser) await browser.close();
  if (server && server.exitCode === null) {
    const done = new Promise((resolve) => server.once("exit", resolve));
    server.kill();
    await done;
  }
  await rm(root, { recursive: true, force: true });
}
