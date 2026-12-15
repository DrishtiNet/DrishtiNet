/**
 * [INPUT]: Loads a desktop release build, Playwright Chromium and WebKit, and disposable in-page IPC fixtures.
 * [OUTPUT]: Checks macOS routes, deferred load failure, exact fixture handoffs, contrast and reduced motion in both appearances.
 * [POS]: Standalone visual integration test. The desktop renderer never imports or serves this file.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const assert = require("node:assert/strict");
const { installSyntheticWorkspace } = require("./rendererVisualFixture.cjs");
const { chromium, webkit } = require(process.env.PLAYWRIGHT_CORE_PATH || "playwright-core");
const root = process.env.DRISHTINET_DESKTOP_DIST || path.resolve(__dirname, "../../build/desktop-release");
const result = fs.mkdtempSync(path.join(require("node:os").tmpdir(), "drishtinet-desktop-qa-"));
const server = http.createServer((req, res) => {
  const u = new URL(req.url, "http://localhost").pathname;
  const file = path.resolve(root, "." + (u === "/" ? "/index.html" : u));
  if (!file.startsWith(root + path.sep) || !fs.existsSync(file)) {
    res.writeHead(404).end();
    return;
  }
  res.setHeader(
    "Content-Type",
    { ".html": "text/html", ".js": "application/javascript", ".css": "text/css" }[path.extname(file)] ||
      "application/octet-stream",
  );
  fs.createReadStream(file).pipe(res);
});
const routes = [
  "Overview",
  "Devices",
  "Monitoring",
  "Inventory",
  "Graph",
  "Incidents",
  "DANIE Intelligence",
  "Evidence",
  "Security Copilot",
  "Offline intelligence",
  "Offline analysis",
  "Capture review",
  "Files and backups",
  "Diagnostics",
  "Recovery",
  "Settings",
  "AI settings",
];
async function exerciseWorkspace(engine, browser) {
  const page = await browser.newPage({
    viewport: { width: 1160, height: 900 },
    reducedMotion: "reduce",
    locale: "en-US",
    timezoneId: "UTC",
  });
  page.setDefaultTimeout(10000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(String(e)));
  await page.route("**/*", (handle) => {
    const url = new URL(handle.request().url());
    return url.origin === "http://127.0.0.1:" + server.address().port ? handle.continue() : handle.abort();
  });
  await page.addInitScript(installSyntheticWorkspace);
  const button = (name) => page.getByRole("button", { name, exact: true });
  async function go(name) {
    if (page.viewportSize().width < 768)
      await page.getByRole("button", { name: /workspace sections$/ }).click();
    await page.locator("#workspace-sections").getByRole("button", { name, exact: true }).click();
    await page.waitForFunction((n) => document.querySelector("#view-title")?.textContent === n, name);
    await page.getByText(`Opening ${name}…`, { exact: true }).waitFor({ state: "hidden" });
  }
  async function widthCheck(context) {
    const dims = await page.evaluate(() => [
      innerWidth,
      document.documentElement.scrollWidth,
      document.querySelector("main").clientWidth,
      document.querySelector("main").scrollWidth,
    ]);
    assert.ok(
      dims[1] <= dims[0] + 1 && dims[3] <= dims[2] + 1,
      engine + " " + context + " " + JSON.stringify(dims),
    );
  }
  async function awaitAppearance() {
    await page.waitForFunction(() => {
      const workspace = document.querySelector(".desktop-workspace");
      const header = document.querySelector("header");
      const palette = getComputedStyle(workspace);
      const rgb = (token) => "rgb(" + palette.getPropertyValue(token).trim().split(/\s+/).join(", ") + ")";
      const headerStyle = getComputedStyle(header);
      return matchMedia("(prefers-color-scheme: dark)").matches === (palette.colorScheme === "dark")
        && headerStyle.backgroundColor === rgb("--dn-surface-1") && headerStyle.color === rgb("--dn-ink")
        && Array.from(document.querySelectorAll(".overview-panel h2")).every(
          (heading) => getComputedStyle(heading).color === rgb("--dn-ink"),
        );
    });
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  }
  async function checkAppearanceAccessibility(scheme) {
    const { text, focus, motion } = await page.locator(".desktop-workspace").evaluate((workspace) => {
      const palette = getComputedStyle(workspace);
      const luminance = (token) => {
        const channels = palette.getPropertyValue("--dn-" + token).trim().split(/\s+/).map(Number);
        const linear = channels.map((value) => {
          const sRGB = value / 255;
          return sRGB <= 0.04045 ? sRGB / 12.92 : ((sRGB + 0.055) / 1.055) ** 2.4;
        });
        return linear[0] * 0.2126 + linear[1] * 0.7152 + linear[2] * 0.0722;
      };
      const contrast = (foreground, background) => {
        const colors = [luminance(foreground), luminance(background)];
        return (Math.max(...colors) + 0.05) / (Math.min(...colors) + 0.05);
      };
      const surfaces = ["canvas", "sidebar", "surface-1", "surface-2", "inset", "accent-wash"];
      return {
        text: Math.min(...["ink", "ink-secondary", "ink-muted", "accent-400"].flatMap((foreground) =>
          surfaces.map((background) => contrast(foreground, background))), contrast("on-primary", "accent-500")),
        focus: Math.min(...surfaces.map((background) => contrast("focus", background))),
        motion: [".workspace-route", ".workspace-find"].every((selector) =>
          getComputedStyle(workspace.querySelector(selector)).transitionProperty === "none"),
      };
    });
    assert.ok(text >= 4.5 && focus >= 3 && motion, `${engine} ${scheme}: ${JSON.stringify({ text, focus, motion })}`);
    console.log(engine, scheme, `desktop token contrast text ${text.toFixed(2)}, focus ${focus.toFixed(2)}, reduced motion`);
  }
  async function shoot(name) {
    await awaitAppearance();
    const label = page.getByText("Synthetic IPC fixture", { exact: true });
    assert.ok(await label.isVisible(), "The screenshot must disclose its fixture data");
    await page.screenshot({
      path: path.join(result, engine + "-" + name + ".png"),
      animations: "disabled",
    });
  }
  await page.goto("http://127.0.0.1:" + server.address().port);
  await button("Open local workspace").click();
  const searchTrigger = button("Search workspace views");
  await searchTrigger.focus();
  await page.keyboard.press("Meta+k");
  const command = page.getByRole("combobox", {name:"Search workspace views"});
  await command.fill("investigation");
  const match = page.getByRole("option", { name: /^Incidents/ });
  await match.waitFor();
  await page.keyboard.press("Escape");
  await searchTrigger.evaluate((element) => {
    if (element !== document.activeElement) throw Error("Command dismissal lost focus");
    const style = getComputedStyle(element);
    if (style.outlineStyle !== "solid" || parseFloat(style.outlineWidth) < 2) throw Error("Keyboard focus outline is absent");
  });
  await searchTrigger.click();
  await command.fill("stored inventory");
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.querySelector("#view-title").textContent === "Inventory");
  await go("Overview");
  await button("Collapse sidebar").click();
  await button("Expand sidebar").click();
  await button("Add device").click();
  await button("Open pairing invitation").waitFor();
  await page.setViewportSize({ width: 375, height: 800 });
  await widthCheck("empty enrollment");
  await shoot("enrollment");
  await button("Monitor this Mac").click();
  await page.getByText("Monitoring is off.", { exact: true }).waitFor();
  await page.evaluate(() => (window.preview = "dense"));
  for (const width of [320, 375, 768, 1160, 1440, 1920]) {
    await page.setViewportSize({ width, height: width < 768 ? 800 : 900 });
    for (const scheme of ["light", "dark"]) {
      await page.emulateMedia({ colorScheme: scheme, reducedMotion: "reduce" });
      await awaitAppearance();
      if (width === 1160) await checkAppearanceAccessibility(scheme);
      for (const route of routes) {
        await go(route);
        if (width === 1160 || width === 375) {
          await shoot(width + "-" + scheme + "-" + route.toLowerCase().replace(/[^a-z]+/g, "-"));
        }
        if (route === "Files and backups") {
          await button("Import flow CSV").click();
          await page.getByRole("heading", { name: "Imported capture forecast", exact: true }).waitFor();
          const details = page.locator("summary").filter({ hasText: "Draft a local forecast note" });
          await details.click();
          const chooser = page.getByRole("combobox", { name: "Choose a model step" });
          assert.equal(await chooser.inputValue(), "");
          await chooser.selectOption("2");
          const note = page.getByRole("region", { name: "Local forecast note" });
          await note.getByText("INITIAL ACCESS", { exact: true }).waitFor();
          await note.getByText("Unverified", { exact: true }).waitFor();
          await note.getByText("a".repeat(64), { exact: true }).waitFor();
          const currentImport = await page.evaluate(() => window.forecastImports);
          await note.getByText(currentImport.toString(16).padStart(32, "0"), { exact: true }).waitFor();
          if (width === 375 && scheme === "dark") await shoot("imported-forecast-note");
          console.log(engine, width, scheme, "imported forecast note");
        }
        if (route === "Overview")
          await page.getByRole("figure", { name: "Bytes per recorded interval" }).waitFor();
        if (route === "Devices") {
          const row = page.getByRole("button", { name: /^Details for/ }).first();
          await row.click();
          await page.locator("dt:visible").filter({ hasText: /^SHA-256 fingerprint$/ }).waitFor();
          const details = page.getByRole("region", { name: "Peer monitoring" });
          await details.getByText("Interface counters only").waitFor();
          const fleet = page.getByRole("region", { name: "Fleet observation coverage" });
          await fleet.getByRole("button", { name: /^(Read|Refresh) fleet coverage$/ }).click();
          const disclosure = fleet.locator("summary").filter({ hasText: "Inspect source provenance" });
          await disclosure.waitFor();
          if (!(await disclosure.evaluate((node) => node.closest("details").open))) await disclosure.click();
          await fleet.getByRole("button", { name: "Inspect flow evidence" }).click();
          const exact = fleet.getByRole("region", { name: "Matched flow evidence" });
          await exact.getByText(/Certified clock offset 10 to 20 ms/).waitFor();
          await exact.getByText(/Inbound from unknown remote/).waitFor();
          await widthCheck("fleet flow provenance");
          if (width === 375 && scheme === "dark") await shoot("fleet-flow-evidence");
          console.log(engine, width, scheme, "fleet flow provenance");
          const twin = page.getByRole("region", {name:"Digital Twin", exact:true});
          await twin.getByLabel("Twin cutoff (UTC)").fill("2026-11-30T10:00:00");
          await twin.getByRole("button", {name:"Find saved topology"}).click();
          await twin.getByRole("combobox", {name:"Stored topology checkpoint"}).selectOption("b".repeat(64));
          await twin.getByRole("button", {name:"Read Twin snapshot"}).click();
          const inferred = twin.getByRole("region", {name:"Inferred reachability from saved topology"});
          await inferred.getByRole("combobox", {name:"Source asset"}).selectOption("saved-gateway");
          await inferred.getByRole("button", {name:"Read saved reachability"}).click();
          await inferred.getByText("Prior gateway → Historical peer", {exact:true}).waitFor();
          await inferred.getByText("saved-connection", {exact:true}).waitFor();
          await widthCheck("inferred reachability from saved topology");
          console.log(engine, width, scheme, "inferred reachability from saved topology");
          if (width === 375 && scheme === "dark") await shoot("inferred-twin-saved-topology");
          if (width === 375 && scheme === "dark") {
            await details.evaluate((section) => section.scrollIntoView({ block: "center" }));
            await shoot("peer-monitoring");
          }
          await fleet.getByRole("button", {name:/^Open device record for /}).click();
          await page.waitForFunction(() => document.activeElement?.getAttribute("aria-label") ===
            "Details for 10000000-0000-4000-a000-000000000100, enrolled");
          await widthCheck("fleet device registry handoff");
          console.log(engine, width, scheme, "fleet device registry handoff");
          await button("Revoke device").click();
          await page.getByText("The device credential changed. Review the refreshed registry before revoking it.", {exact:true}).waitFor();
          await row.locator("xpath=self::*[@aria-expanded='false']").waitFor();
          assert.equal(await row.getAttribute("aria-expanded"), "false");
          await row.click();
          await page.getByText("9".repeat(64), {exact:true}).waitFor();
          assert.equal(await page.getByText("Device revoked.", {exact:true}).count(), 0);
          await widthCheck("credential-bound revocation refresh");
          console.log(engine, width, scheme, "credential-bound revocation refresh");
          await page.evaluate(() => { window.revocationFixture = false; });
        }
        if (route === "DANIE Intelligence") {
          await page.getByText("D · d_only_lab_fixture").waitFor();
          await button("Read enrolled identities").click();
          const identity = page.getByRole("combobox", { name: "Enrolled identity" });
          await identity.selectOption("10000000-0000-4000-a000-000000000100");
          const scope = page.getByRole("group", { name: "Selected peer intelligence" });
          await scope.getByRole("button", { name: "Read training status" }).waitFor();
          await scope.getByRole("region", { name: "DANIE shadow fusion" }).waitFor();
        }
        if (route === "Security Copilot") {
          await button("Load stored evidence for explanation").click();
          await page.getByText("Stored assets (8)", { exact: true }).click();
          await button("Explain asset fixture-0").click();
          await page.getByRole("heading", { name: "Local evidence explanation" }).waitFor();
          assert.equal(await button("Save checkpoint").count(), 0);
        }
        if (route === "Graph") {
          await button("Zoom in").click();
          await button("Fit to view").click();
          await page.getByRole("list", { name: "Topology assets" }).getByRole("button").first().click();
        }
        if (route === "Incidents") {
          const inbox = page.getByRole("list", { name: "Saved incidents" });
          await inbox.getByRole("button").first().click();
          await page.getByText("Inbox only · permission denied").waitFor();
          await page.getByText("d_only_lab_fixture", { exact: true }).waitFor();
          if (width >= 1024) {
            const devicePane = page.getByRole("slider", { name: "Inbox width" });
            await devicePane.focus();
            await page.keyboard.press("ArrowRight");
            assert.equal(await devicePane.inputValue(), "20");
          }
          await widthCheck("Selected incident at " + width);
          if (width === 375 && scheme === "dark") {
            await page.getByRole("group", { name: "Selected incident" }).evaluate(el => el.scrollIntoView({ block: "start" }));
            await shoot("incident");
          }
          await button("Back to incident list").click();
        }
        if (route === "Monitoring") {
          await button("Load saved flow history").click();
          await page.getByText("Committed flow window", { exact: true }).waitFor();
          await page
            .getByRole("region", { name: "Saved flow history" })
            .getByRole("button", { name: /^Inspect / })
            .first()
            .click();
        }
        if (route === "Evidence") {
          const hideCheckpoint = button("Hide checkpoint history");
          if (await hideCheckpoint.count()) await hideCheckpoint.click();
          await button("View checkpoint history").click();
          await page.getByRole("combobox", { name: "Compare a saved checkpoint" }).selectOption("b".repeat(64));
          await button("Replay checkpoint reachability").click();
          const replay = page.getByRole("region", { name: "Saved checkpoint replay" });
          await replay.getByText("USD 120.50", { exact: true }).waitFor();
          await replay.getByText("Stored reachable paths (1)", { exact: true }).click();
          await replay.getByRole("list", { name: "Replayed paths" })
            .getByText("Prior gateway (saved-gateway) → Historical peer (saved-peer)", { exact: true }).waitFor();
          await replay.getByText(/Observation time is unavailable/).waitFor();
          await widthCheck("saved checkpoint replay");
          console.log(engine, width, scheme, "saved checkpoint replay");
          if (width === 375 && scheme === "dark") await shoot("saved-checkpoint-replay");
          const simulation = page.locator("section").filter({ has: page.getByRole("heading", {name:"Counterfactual preview", exact:true}) }).last();
          await simulation.getByRole("combobox", { name: "Target" }).selectOption("fixture-0");
          await simulation.getByRole("button", { name: "Preview change" }).click();
          const paths = simulation.getByText("Modeled path changes (2)", { exact: true });
          await paths.click();
          await simulation.getByText("Stored connections connection-0, connection-1", { exact: true }).waitFor();
          await simulation.getByText("No path remains in this scenario.", { exact: true }).first().waitFor();
          await widthCheck("modeled stored path changes");
          console.log(engine, width, scheme, "modeled stored path changes");
          if (width === 375 && scheme === "dark") await shoot("modeled-stored-path-changes");
          const suggestion = simulation.getByRole("region", {name:"Local advisory suggestion"});
          await suggestion.getByRole("button", {name:"Request local suggestion"}).click();
          await suggestion.getByRole("heading", {name:"Generated suggestion from local Ollama"}).waitFor();
          await suggestion.getByRole("list", {name:"Suggestion evidence"}).getByText("connection-0",{exact:true}).waitFor();
          await widthCheck("scoped local advisory suggestion");
          if (width === 375 && scheme === "dark") await shoot("scoped-local-advisory");
          await suggestion.getByRole("button", {name:"Fill preview selectors"}).click();
          assert.equal(await simulation.getByRole("combobox", {name:"Hypothetical change"}).inputValue(), "block_recorded_connection");
          assert.equal(await simulation.getByRole("combobox", {name:"Target"}).inputValue(), "connection-0");
          console.log(engine, width, scheme, "scoped local advisory suggestion");
          await simulation.getByRole("combobox", {name:"Hypothetical change"}).selectOption("isolate_recorded_asset");
          await simulation.getByRole("combobox", {name:"Target"}).selectOption("fixture-1");
          await simulation.getByRole("button", {name:"Preview change"}).click();
          await simulation.getByText("Review modeled asset isolation for fixture-1.", {exact:true}).waitFor();
          assert.equal(await simulation.getByRole("button", {name:"Request local suggestion"}).count(), 0);
          await simulation.getByText("Verification and reversal", {exact:true}).click();
          await simulation.getByText(/Confirm the asset’s current connections/).waitFor();
          for (const label of ["Why review this change", "Potential impact", "Check before changing", "Required approval"]) {
            await simulation.getByText(label, {exact:true}).waitFor();
          }
          await simulation.getByText(/Get separate approval from the responsible owner/).waitFor();
          await simulation.getByText(/Record the existing segment/).waitFor();
          await widthCheck("manual stored asset isolation");
          console.log(engine, width, scheme, "manual stored asset isolation");
          await page.getByText("Stored assets (8)", { exact: true }).click();
          await button("Details for asset fixture-0").click();
          const review = page.getByRole("region", { name: "Review npm package advisories" });
          await review.getByLabel("npm package name").fill("@example/fixture");
          await review.getByLabel("Exact version (optional)").fill("1.2.3");
          await review.getByRole("button", { name: "Choose publisher JSON" }).click();
          await review.getByText("Stale pack", { exact: false }).waitFor();
          await review.getByText("CVE-2026-1001", { exact: true }).waitFor();
          await review.getByText("Review provenance", { exact: true }).click();
          await widthCheck("reviewed asset package details");
          const occurrences = page.getByRole("region", { name: "Package observations" });
          await occurrences.getByLabel("Observed npm package name").fill("@example/attested");
          const record = occurrences.getByRole("button", { name: "Record package observation" });
          await record.click();
          const check = occurrences.getByRole("button", { name: "Check saved observation" });
          await check.click();
          await occurrences.getByText("No exact saved observation receipt was returned.", { exact: true }).waitFor();
          assert.ok(await record.isDisabled());
          await check.click();
          await occurrences.getByText(/Observation saved locally/).waitFor();
          await occurrences.getByRole("button", { name: "View saved package observations" }).click();
          await occurrences.getByRole("list", { name: "Saved package observations" })
            .getByText("@example/attested", { exact: true }).waitFor();
          await widthCheck("operator-attested package history");
          console.log(engine, width, scheme, "operator-attested package history");
          if (width === 375 && scheme === "dark") await shoot("asset-package-observation");
          if (width === 375 && scheme === "dark") await shoot("asset-package-review");
        }
        await widthCheck(width + " " + scheme + " " + route);
        const shots = {
          320: "Devices",
          375: "Monitoring",
          768: "Incidents",
          1160: "Graph",
          1440: "Overview",
          1920: "Evidence",
        };
        if (route === shots[width] && (scheme === "dark") === [375, 1160, 1920].includes(width)) {
          if (route === "Devices") await page.locator("main").evaluate((el) => (el.scrollTop = 0));
          if (route === "Monitoring")
            await page
              .getByText("Committed flow window", { exact: true })
              .evaluate((el) => el.scrollIntoView({ block: "start" }));
          if (route === "Graph") await page.locator("main").evaluate((el) => (el.scrollTop = 0));
          await shoot(width + "-" + scheme);
        }
      }
      console.log(engine, width, scheme, routes.length + " views");
    }
  }
  await page.evaluate(() => (window.preview = "degraded"));
  await go("Overview");
  await button("Retry device registry").waitFor();
  await page.setViewportSize({ width: 768, height: 840 });
  await page.emulateMedia({ colorScheme: "light" });
  await widthCheck("degraded overview");
  await shoot("degraded");
  await page.evaluate(() => (window.preview = "empty"));
  await button("Retry device registry").click();
  await button("Add device").waitFor();
  await page.evaluate(() => (window.preview = "engineDown"));
  await page.getByText("Local engine unavailable.", { exact: true }).waitFor();
  await go("Recovery");
  await button("Recover workspace copy").first().waitFor();
  await go("AI settings");
  await page.getByText("Local Ollama is off.", { exact: true }).waitFor();
  await button("OpenAI").click();
  assert.equal(await button("OpenAI").getAttribute("aria-pressed"), "true");
  await go("Recovery");
  await go("AI settings");
  assert.equal(await button("OpenAI").getAttribute("aria-pressed"), "true");
  await page.evaluate(() => localStorage.setItem("drishtinet.desktop.aiSettings.ollamaEndpoint",
    JSON.stringify({host:"::1",port:12434})));
  await button("Local Ollama").click();
  await page.getByText("Local Ollama is off.", {exact:true}).waitFor();
  assert.equal(await page.getByLabel("Port", {exact:true}).inputValue(), "12434");
  await widthCheck("offline provider preferences");
  console.log(engine, "offline provider preferences");
  assert.deepEqual(errors, []);
  assert.deepEqual(await page.evaluate(() => window.unknownReads), []);
  console.log(engine, browser.version(), "success");
  await page.close();
}

async function exerciseDeferredViewFailure(engine, browser) {
  const page = await browser.newPage({ viewport: { width: 1160, height: 900 } });
  const origin = "http://127.0.0.1:" + server.address().port;
  let finishLoad;
  const load = new Promise((resolve) => { finishLoad = resolve; });
  let deviceLoads = 0;
  try {
    await page.route("**/*", async (route) => {
      const { origin: requestOrigin, pathname } = new URL(route.request().url());
      if (requestOrigin !== origin) return route.abort();
      if (/^\/assets\/EndpointPairingPanel-[^/]+\.js$/.test(pathname)) {
        deviceLoads += 1;
        await load;
        return route.abort();
      }
      return route.continue();
    });
    await page.addInitScript(installSyntheticWorkspace);
    await page.goto(origin);
    await page.getByRole("button", { name: "Open local workspace", exact: true }).click();
    await page.getByText("Network observations", { exact: true }).waitFor();
    assert.equal(deviceLoads, 0, "Overview loaded the Devices module");
    await page.getByRole("button", { name: "Devices", exact: true }).click();
    await page.getByText("Opening Devices…", { exact: true }).waitFor();
    finishLoad();
    await page.getByRole("alert").filter({ hasText: "Could not open Devices." }).waitFor();
    assert.equal(deviceLoads, 1);
    await page.getByRole("button", { name: "Overview", exact: true }).click();
    await page.getByText("Network observations", { exact: true }).waitFor();
    console.log(engine, "isolated a failed Devices module and returned to Overview");
  } finally {
    finishLoad();
    await page.close();
  }
}

(async () => {
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  console.log(result);
  try {
    assert.ok(
      fs.existsSync(path.join(root, "index.html")),
      "Build the desktop-release renderer before running this check",
    );
    const results = await Promise.allSettled(
      [
        [chromium, { channel: process.env.CHROMIUM_CHANNEL }, "chromium"],
        [webkit, { executablePath: process.env.WEBKIT_EXECUTABLE }, "webkit"],
      ].map(async ([api, opt, tag]) => {
        const browser = await api.launch({ ...opt, headless: true });
        try {
          await exerciseWorkspace(tag, browser);
          await exerciseDeferredViewFailure(tag, browser);
        } finally {
          await browser.close();
        }
      }),
    );
    for (const r of results)
      if (r.status === "rejected") {
        console.error(r.reason);
        process.exitCode = 1;
      }
  } finally {
    server.close();
  }
})();
