import { chromium } from "playwright";
import AxeBuilder from "@axe-core/playwright";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";

const distDir = path.resolve(process.cwd(), "dist");
const outDir = path.resolve(process.cwd(), "../../../artifacts/local-demo/react");
fs.mkdirSync(outDir, { recursive: true });

const mimeTypes = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".woff2": "font/woff2",
  ".svg": "image/svg+xml",
  ".png": "image/png",
};

const server = http.createServer((req, res) => {
  const urlPath = (req.url || "/").split("?")[0];
  const rel = urlPath === "/" ? "index.html" : urlPath.replace(/^\/+/, "");
  const full = path.resolve(distDir, rel);
  if (!full.startsWith(distDir) || !fs.existsSync(full)) {
    res.writeHead(404);
    res.end("Not Found");
    return;
  }
  const ext = path.extname(full);
  res.writeHead(200, { "Content-Type": mimeTypes[ext] || "application/octet-stream" });
  fs.createReadStream(full).pipe(res);
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const baseUrl = `http://127.0.0.1:${port}`;

const chromePath = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const browser = await chromium.launch({
  executablePath: process.env.SEALED_TEST_CHROMIUM || (fs.existsSync(chromePath) ? chromePath : undefined),
  headless: true,
});

const remoteRequests = [];
const pageErrors = [];
const consoleErrors = [];
const report = { checks: [], a11yViolations: [], viewports: [], screenshots: [] };

try {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2 });
  const page = await context.newPage();

  page.on("request", (req) => {
    const u = req.url();
    if (!u.startsWith(baseUrl) && !u.startsWith("data:") && !u.startsWith("about:")) {
      remoteRequests.push(u);
    }
  });
  page.on("pageerror", (e) => pageErrors.push(e.message));
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });

  // 1. Capture Exploration A vs Exploration B (Light & Dark) for honest side-by-side comparison
  for (const exp of ["a", "b"]) {
    for (const theme of ["dark", "light"]) {
      await page.goto(`${baseUrl}/?explore=${exp}&theme=${theme}&view=conversations`, { waitUntil: "networkidle" });
      await page.waitForSelector('h2:has-text("Conversations")');
      const shot = path.join(outDir, `explore_${exp}_${theme}.png`);
      await page.screenshot({ path: shot, fullPage: false });
      report.screenshots.push(path.basename(shot));
    }
  }

  // 2. Capture all primary views in Direction A (Dark & Light) + Inspector + Modals
  const views = ["conversations", "calls", "contacts", "recovery", "settings"];
  for (const view of views) {
    for (const theme of ["dark", "light"]) {
      await page.goto(`${baseUrl}/?explore=a&theme=${theme}&view=${view}`, { waitUntil: "networkidle" });
      await page.waitForTimeout(150);
      if (view === "conversations") {
        // Verify first message row is NEVER clipped beneath the conversation header
        const clipCheck = await page.evaluate(() => {
          const header = document.querySelector("section header");
          const firstRow = document.querySelector('[data-index="0"]');
          if (!header || !firstRow) return { ok: false, header: !!header, row: !!firstRow };
          const hr = header.getBoundingClientRect();
          const rr = firstRow.getBoundingClientRect();
          return { ok: rr.top >= hr.bottom - 1, headerBottom: hr.bottom, rowTop: rr.top };
        });
        if (!clipCheck.ok) {
          throw new Error(
            `Top message clipped in conversations/${theme}: rowTop=${clipCheck.rowTop} < headerBottom=${clipCheck.headerBottom}`
          );
        }
        // Open Peer Identity Inspector on conversations shot so both main canvas & inspector are verified
        await page.click('button[aria-label="Toggle peer inspector"]');
        await page.waitForTimeout(100);
      }
      if (view === "settings" && theme === "dark") {
        await page.click('button:has-text("Audio & Video")');
        await page.waitForTimeout(120);
        const avShot = path.join(outDir, "react_settings_audio_video_dark.png");
        await page.screenshot({ path: avShot, fullPage: false });
        report.screenshots.push(path.basename(avShot));
        await page.click('button:has-text("Appearance")');
        await page.waitForTimeout(80);
      }
      const shot = path.join(outDir, `react_${view}_${theme}.png`);
      await page.screenshot({ path: shot, fullPage: false });
      report.screenshots.push(path.basename(shot));

      // Verify zero horizontal overflow & run Axe WCAG 2.2 AA accessibility audit
      const overflow = await page.evaluate(() => ({
        scrollW: document.documentElement.scrollWidth,
        clientW: document.documentElement.clientWidth,
      }));
      if (overflow.scrollW > overflow.clientW + 2) {
        throw new Error(`Horizontal overflow in ${view}/${theme}: ${overflow.scrollW} > ${overflow.clientW}`);
      }

      const axe = await new AxeBuilder({ page })
        .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
        .analyze();
      if (axe.violations.length > 0) {
        report.a11yViolations.push({ view, theme, violations: axe.violations.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.length })) });
      }
      report.checks.push({ view, theme, overflow: false, a11yCount: axe.violations.length });
    }
  }

  // 3. Capture QR Pairing Modal, Full 60-Digit Safety Number Modal, Command Palette, and Onboarding (locked)
  await page.goto(`${baseUrl}/?explore=a&theme=dark&view=conversations`, { waitUntil: "networkidle" });
  await page.keyboard.press("Control+k");
  await page.waitForSelector('input[aria-label="Search commands"]');
  await page.screenshot({ path: path.join(outDir, "react_command_palette_dark.png") });
  await page.keyboard.press("Escape");

  await page.click('button[aria-label="Lock Vault"]');
  await page.waitForSelector('h1:has-text("Unlock your local vault")');
  await page.screenshot({ path: path.join(outDir, "react_onboarding_dark.png") });
  await page.click('button:has-text("Light")');
  await page.waitForTimeout(100);
  await page.screenshot({ path: path.join(outDir, "react_onboarding_light.png") });

  // 4. Multi-viewport layout matrix (900x600, 1280x800, 1440x900, 1920x1080)
  for (const [w, h] of [
    [900, 600],
    [1280, 800],
    [1440, 900],
    [1920, 1080],
  ]) {
    await page.setViewportSize({ width: w, height: h });
    await page.goto(`${baseUrl}/?explore=a&theme=dark&view=conversations`, { waitUntil: "networkidle" });
    await page.waitForSelector('h2:has-text("Conversations")');
    const ov = await page.evaluate(() => ({
      scrollW: document.documentElement.scrollWidth,
      clientW: document.documentElement.clientWidth,
    }));
    if (ov.scrollW > ov.clientW + 2) {
      throw new Error(`Viewport ${w}x${h} horizontal overflow: ${ov.scrollW} > ${ov.clientW}`);
    }
    report.viewports.push({ width: w, height: h, ok: true });
  }

  // Exercise the actual composer and the received display of the same synthetic text.
  // Scale CSS text, independent of the screenshot device pixel ratio.
  await page.setViewportSize({ width: 1600, height: 1000 });
  for (const theme of ["dark", "light"]) {
    await page.goto(`${baseUrl}/?explore=a&theme=${theme}&view=conversations`, { waitUntil: "networkidle" });
    const composer = page.getByRole("textbox", { name: "Message composer" });
    await composer.waitFor();
    const initial = await composer.evaluate(el => parseFloat(getComputedStyle(el).fontSize));
    await page.evaluate(() => {
      const root = document.documentElement;
      root.style.fontSize = (parseFloat(getComputedStyle(root).fontSize) * 2) + "px";
    });
    const rtl = "نحن بخير، سنلتقي عند المدرسة. ١٢٣";
    await composer.fill(rtl);
    await composer.press("Enter");
    const message = page.getByRole("region", { name: "Conversation history" }).getByText(rtl, { exact: true });
    await message.waitFor();
    await page.getByRole("button", { name: "Attach encrypted file" }).focus();
    await page.keyboard.press("Tab");
    const metrics = await composer.evaluate(el => ({
      keyboard: el === document.activeElement && el.matches(":focus-visible") &&
        getComputedStyle(el).outlineStyle !== "none" && parseFloat(getComputedStyle(el).outlineWidth) >= 2,
      size: parseFloat(getComputedStyle(el).fontSize),
      visible: el.getBoundingClientRect().bottom <= innerHeight && el.getBoundingClientRect().width > 80,
    }));
    const layout = await message.evaluate(async el => {
      // A mounted row can still be outside its scroll region. Let font
      // shaping, virtual measurement and keyboard focus settle. Do not
      // scroll or resize the message on the application's behalf.
      await document.fonts.ready;
      const history = el.closest('[role="region"]');
      const end = performance.now() + 2500;
      let previous, stable = 0, snapshot;
      do {
        await new Promise(resolve => requestAnimationFrame(resolve));
        const bounds = el.getBoundingClientRect();
        const viewport = history.getBoundingClientRect();
        const visible = el.isConnected && bounds.width > 0 && bounds.height > 0 &&
          bounds.top >= viewport.top - 1 && bounds.bottom <= viewport.bottom + 1 &&
          bounds.left >= viewport.left - 1 && bounds.right <= viewport.right + 1 &&
          el.scrollWidth <= el.clientWidth + 1;
        snapshot = {
          direction: getComputedStyle(el).direction, size: parseFloat(getComputedStyle(el).fontSize),
          visible, bounds: bounds.toJSON(), viewport: viewport.toJSON(),
          scrollTop: history.scrollTop, scrollWidth: el.scrollWidth, clientWidth: el.clientWidth,
        };
        const key = JSON.stringify(snapshot);
        stable = visible ? (key === previous ? stable + 1 : 1) : 0;
        previous = key;
        if (stable === 3) return snapshot;
      } while (performance.now() < end);
      return { ...snapshot, visible: false, stable };
    });
    if (!metrics.keyboard || !metrics.visible || !layout.visible || layout.direction !== "rtl" ||
        metrics.size < initial * 2 - 0.1 || layout.size < initial * 2 - 0.1) {
      throw new Error("Keyboard, RTL or text scaling regression " + JSON.stringify({ theme, initial, metrics, layout }));
    }
    const name = `react_rtl_focus_200_${theme}.png`;
    await page.screenshot({ path: path.join(outDir, name) });
    report.screenshots.push(name);
    report.checks.push({ view: "conversations", theme, initial, metrics, layout });

    await page.goto(`${baseUrl}/?explore=a&theme=${theme}&view=conversations`, { waitUntil: "networkidle" });
    await page.getByText("David (Key Changed)", {exact:true}).first().click();
    await page.getByRole("alert").filter({hasText:"Messages and calls are paused"}).waitFor();
    const held = "موقوف";
    await composer.fill(held);
    await composer.press("Enter");
    if (await composer.inputValue() !== held) throw new Error("Held draft lost");
    for (const label of ["Attach encrypted file","Start audio call","Start video call","Send encrypted message"]) {
      const button = page.getByRole("button", { name:label, exact:true });
      if (!(await button.isVisible()) || !(await button.isDisabled()))
        throw new Error("Key hold missing for " + label);
    }
    const compare = page.getByRole("button",{name:"Compare 60 Digits"});
    await compare.focus();
    await page.keyboard.press("Enter");
    const entry=page.getByLabel(/Enter all 60 digits/);
    await entry.waitFor();
    if (!(await entry.isVisible()) || !(await page.getByRole("dialog").evaluate(el=>el.contains(document.activeElement))))
      throw new Error("Comparison dialog focus escaped");
    const compareName = `react_key_change_${theme}.png`;
    await page.screenshot({ path:path.join(outDir,compareName) });
    report.screenshots.push(compareName);
    report.checks.push({view:"key-change", theme, draftPreserved:true, actionsDisabled:4, dialogFocus:true});
  }

  if (remoteRequests.length > 0) {
    throw new Error(`Unexpected remote runtime requests detected: ${remoteRequests.join(", ")}`);
  }
  if (pageErrors.length > 0) {
    throw new Error(`Uncaught page errors: ${pageErrors.join("; ")}`);
  }

  fs.writeFileSync(path.join(outDir, "playwright_audit.json"), JSON.stringify(report, null, 2));
  console.log(`PASS: Playwright visual, multi-viewport (4), offline zero-remote-request, and Axe WCAG 2.2 AA audit completed (${report.screenshots.length + 3} screenshots, ${report.a11yViolations.length} a11y violation groups, 0 remote requests, 0 page errors).`);
  if (report.a11yViolations.length > 0) {
    console.error("A11Y VIOLATIONS:", JSON.stringify(report.a11yViolations, null, 2));
    process.exitCode = 1;
  }
} finally {
  await browser.close();
  server.close();
}
