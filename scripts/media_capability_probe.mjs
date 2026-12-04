#!/usr/bin/env node
/**
 * COR-14: media platform capability probe (capability survey only).
 *
 * Prints JSON to stdout. Optionally writes a gitignored dump under
 * experiments/media_capability/results/.
 *
 * Does not implement SFrame / custom media crypto. Preserves DTLS-SRTP as the
 * operational media path. No per-frame public-key operations.
 */
import { spawn, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Worker as NodeWorker } from "node:worker_threads";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");
const EXP = join(ROOT, "experiments", "media_capability");
const TEMPLATE = join(EXP, "results.template.json");
const RESULTS_DIR = join(EXP, "results");
const PROBE_CORE = join(EXP, "probe_core.js");

function status(ok, detail) {
  if (ok === true) return { status: "pass", detail: detail || null };
  if (ok === false) return { status: "fail", detail: detail || null };
  return { status: "unsupported", detail: detail || null };
}

async function probeNodeWorker() {
  try {
    const w = new NodeWorker(
      "const { parentPort } = require('worker_threads'); parentPort.postMessage({ ok: true });",
      { eval: true }
    );
    const data = await new Promise((resolveP, reject) => {
      const t = setTimeout(() => reject(new Error("timeout")), 3000);
      w.once("message", (msg) => {
        clearTimeout(t);
        resolveP(msg);
      });
      w.once("error", (err) => {
        clearTimeout(t);
        reject(err);
      });
    });
    await w.terminate();
    return status(Boolean(data && data.ok), "worker_threads eval ok");
  } catch (err) {
    return status(false, String(err && err.message ? err.message : err));
  }
}

function findChrome() {
  const candidates = [
    process.env.CHROME_PATH,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
  ].filter(Boolean);
  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  return null;
}

function chromeVersion(chromePath) {
  try {
    const out = spawnSync(chromePath, ["--version"], {
      encoding: "utf8",
      timeout: 5000,
    });
    return (out.stdout || out.stderr || "").trim() || null;
  } catch {
    return null;
  }
}

function swVers() {
  try {
    const out = spawnSync("sw_vers", ["-productVersion"], {
      encoding: "utf8",
      timeout: 3000,
    });
    return (out.stdout || "").trim() || null;
  } catch {
    return null;
  }
}

function httpGetJson(url) {
  return new Promise((resolveP, reject) => {
    const req = http.get(url, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (c) => {
        body += c;
      });
      res.on("end", () => {
        try {
          resolveP(JSON.parse(body));
        } catch (err) {
          reject(err);
        }
      });
    });
    req.on("error", reject);
    req.setTimeout(5000, () => {
      req.destroy(new Error("HTTP timeout"));
    });
  });
}

function hasGlobalWebSocket() {
  return typeof WebSocket !== "undefined";
}

async function cdpCall(ws, method, params = {}) {
  const id = cdpCall._id = (cdpCall._id || 0) + 1;
  const payload = JSON.stringify({ id, method, params });
  return new Promise((resolveP, reject) => {
    const timer = setTimeout(() => {
      ws.removeEventListener("message", onMsg);
      reject(new Error("CDP timeout for " + method));
    }, 20000);
    function onMsg(ev) {
      let msg;
      try {
        msg = JSON.parse(typeof ev.data === "string" ? ev.data : ev.data.toString());
      } catch {
        return;
      }
      if (msg.id !== id) return;
      clearTimeout(timer);
      ws.removeEventListener("message", onMsg);
      if (msg.error) reject(new Error(JSON.stringify(msg.error)));
      else resolveP(msg.result);
    }
    ws.addEventListener("message", onMsg);
    ws.send(payload);
  });
}

async function openCdpSocket(wsUrl) {
  if (hasGlobalWebSocket()) {
    const ws = new WebSocket(wsUrl);
    await new Promise((resolveP, reject) => {
      ws.addEventListener("open", resolveP);
      ws.addEventListener("error", reject);
    });
    return ws;
  }
  // Tiny dependency-free WebSocket client for Node 18 (Chrome CDP is text frames).
  const { connectWs } = await import("./_media_probe_ws.mjs");
  return connectWs(wsUrl);
}

function startStaticServer(rootDir) {
  const server = http.createServer((req, res) => {
    const reqPath = decodeURIComponent((req.url || "/").split("?")[0]);
    const safe = reqPath === "/" ? "/probe.html" : reqPath;
    const filePath = join(rootDir, safe.replace(/^\//, ""));
    if (!filePath.startsWith(rootDir) || !existsSync(filePath)) {
      res.writeHead(404);
      res.end("not found");
      return;
    }
    const body = readFileSync(filePath);
    const type = filePath.endsWith(".js")
      ? "text/javascript; charset=utf-8"
      : "text/html; charset=utf-8";
    res.writeHead(200, { "Content-Type": type });
    res.end(body);
  });
  return new Promise((resolveP) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolveP({ server, port: addr.port });
    });
  });
}

/**
 * Run probe_core.js inside headless Chrome via CDP on http://127.0.0.1
 * (secure context so mediaDevices is available).
 */
async function probeChromeHeadless(chromePath) {
  if (!existsSync(PROBE_CORE)) {
    return { error: "probe_core.js missing", probes: {} };
  }
  const coreSrc = readFileSync(PROBE_CORE, "utf8");
  const userData = mkdtempSync(join(tmpdir(), "sealed-media-probe-"));
  const { server, port: staticPort } = await startStaticServer(EXP);
  const pageUrl = `http://127.0.0.1:${staticPort}/probe.html`;
  const args = [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--autoplay-policy=no-user-gesture-required",
    "--use-fake-device-for-media-stream",
    "--use-fake-ui-for-media-stream",
    `--user-data-dir=${userData}`,
    "--remote-debugging-port=0",
    `--remote-debugging-address=127.0.0.1`,
    "about:blank",
  ];

  const child = spawn(chromePath, args, {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (c) => {
    stderr += c;
  });

  try {
    const wsBrowserUrl = await new Promise((resolveP, reject) => {
      const deadline = Date.now() + 20000;
      const tick = () => {
        const m = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (m) {
          resolveP(m[1]);
          return;
        }
        const active = join(userData, "DevToolsActivePort");
        if (existsSync(active)) {
          try {
            const lines = readFileSync(active, "utf8").trim().split(/\r?\n/);
            const port = lines[0];
            if (port && /^\d+$/.test(port)) {
              resolveP(`http-port:${port}`);
              return;
            }
          } catch {
            /* retry */
          }
        }
        if (Date.now() > deadline) {
          reject(
            new Error(
              "No DevTools endpoint. stderr=" + stderr.slice(0, 400)
            )
          );
          return;
        }
        setTimeout(tick, 50);
      };
      tick();
    });

    let port;
    if (wsBrowserUrl.startsWith("http-port:")) {
      port = wsBrowserUrl.slice("http-port:".length);
    } else {
      const u = new URL(wsBrowserUrl);
      port = u.port;
    }

    let version;
    for (let i = 0; i < 50; i++) {
      try {
        version = await httpGetJson(`http://127.0.0.1:${port}/json/version`);
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    if (!version) throw new Error("DevTools HTTP endpoint not ready");

    const newTarget = await httpGetJson(
      `http://127.0.0.1:${port}/json/new?${encodeURIComponent(pageUrl)}`
    ).catch(async () => {
      return new Promise((resolveP, reject) => {
        const req = http.request(
          {
            host: "127.0.0.1",
            port,
            path: "/json/new?" + encodeURIComponent(pageUrl),
            method: "PUT",
          },
          (res) => {
            let body = "";
            res.on("data", (c) => {
              body += c;
            });
            res.on("end", () => {
              try {
                resolveP(JSON.parse(body));
              } catch (e) {
                reject(e);
              }
            });
          }
        );
        req.on("error", reject);
        req.end();
      });
    });

    const pageWs =
      newTarget.webSocketDebuggerUrl ||
      (await httpGetJson(`http://127.0.0.1:${port}/json/list`)).find(
        (t) => t.type === "page" && (t.url || "").includes("127.0.0.1")
      )?.webSocketDebuggerUrl ||
      (await httpGetJson(`http://127.0.0.1:${port}/json/list`)).find(
        (t) => t.type === "page"
      )?.webSocketDebuggerUrl;
    if (!pageWs) throw new Error("No page webSocketDebuggerUrl");

    const ws = await openCdpSocket(pageWs);
    await cdpCall(ws, "Page.enable");
    await cdpCall(ws, "Runtime.enable");
    await cdpCall(ws, "Page.navigate", { url: pageUrl });
    // Wait for document ready
    await cdpCall(ws, "Runtime.evaluate", {
      expression:
        "new Promise((r)=>{if(document.readyState==='complete')r(true);else window.addEventListener('load',()=>r(true));})",
      awaitPromise: true,
    });

    const expression = `
      (async () => {
        ${coreSrc}
        const report = await globalThis.SealedMediaCapabilityProbe.runAll({});
        report.environment = report.environment || {};
        report.environment.pageUrl = location.href;
        return JSON.stringify(report);
      })()
    `;
    const result = await cdpCall(ws, "Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    ws.close();

    if (result.exceptionDetails) {
      throw new Error(
        "Probe evaluation failed: " +
          JSON.stringify(result.exceptionDetails).slice(0, 500)
      );
    }
    const report = JSON.parse(result.result.value);
    return {
      chrome_path: chromePath,
      chrome_version: chromeVersion(chromePath) || version.Browser || null,
      environment: report.environment || null,
      probes: report.probes || {},
    };
  } finally {
    try {
      child.kill("SIGKILL");
    } catch {
      /* ignore */
    }
    try {
      server.close();
    } catch {
      /* ignore */
    }
    try {
      rmSync(userData, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  }
}

async function main() {
  const write = process.argv.includes("--write");
  const chromePath = findChrome();
  const template = existsSync(TEMPLATE)
    ? JSON.parse(readFileSync(TEMPLATE, "utf8"))
    : {};

  const nodeProbes = {
    Worker: await probeNodeWorker(),
    RTCPeerConnection: status(
      null,
      "Node has no WebRTC without a native addon; use Chrome/WebView probe"
    ),
    getUserMedia: status(null, "not applicable in Node"),
    RTCRtpScriptTransform: status(null, "not applicable in Node"),
    createEncodedStreams_sender: status(null, "not applicable in Node"),
    createEncodedStreams_receiver: status(null, "not applicable in Node"),
  };

  let chromeBlock = {
    status: "unsupported",
    detail: "Google Chrome / Chromium not found on this host",
    probes: {},
  };
  if (chromePath) {
    try {
      chromeBlock = await probeChromeHeadless(chromePath);
      chromeBlock.status = "ok";
    } catch (err) {
      chromeBlock = {
        status: "fail",
        detail: String(err && err.message ? err.message : err),
        chrome_path: chromePath,
        probes: {},
      };
    }
  }

  const report = {
    schema: "sealed-media-capability-v1",
    probed_at: new Date().toISOString(),
    host: {
      os: process.platform === "darwin" ? "macOS" : process.platform,
      os_version: swVers(),
      arch: process.arch,
      node: process.version,
      chrome_version: chromeBlock.chrome_version || null,
      pywebview_version: "6.2.1",
      webview_engine_expected: "WKWebView (Cocoa) on macOS",
    },
    notes: template.notes || {
      signaling_vs_media:
        "PQ E2EE covers call signaling envelopes; media remains classical DTLS-SRTP.",
      sframe_key_distribution:
        "SFrame needs authenticated key distribution; not provided by SFrame alone.",
      preserve_dtls_srtp: true,
      no_custom_media_crypto: true,
      no_agpl: true,
      no_per_frame_public_key_ops: true,
    },
    targets: {
      node: {
        runtime: process.version,
        probes: nodeProbes,
      },
      chrome_headless: chromeBlock,
      pywebview_wkwebview: {
        status: "manual_or_expected",
        expectation:
          "Sealed GUI uses pywebview→WKWebView on macOS. Expect RTCPeerConnection + getUserMedia; encoded-transform APIs often unsupported vs Chrome. Open experiments/media_capability/probe.html inside the GUI to record actual probes.",
        probes: {},
      },
    },
    summary_table: buildSummary(nodeProbes, chromeBlock),
  };

  const text = JSON.stringify(report, null, 2);
  process.stdout.write(text + "\n");

  if (write) {
    mkdirSync(RESULTS_DIR, { recursive: true });
    const stamp = report.probed_at.replace(/[:.]/g, "-");
    const outPath = join(RESULTS_DIR, `probe-${stamp}.json`);
    writeFileSync(outPath, text);
    process.stderr.write(`Wrote ${outPath}\n`);
  }
}

function buildSummary(nodeProbes, chromeBlock) {
  const chromeProbes = chromeBlock.probes || {};
  const names = [
    "RTCPeerConnection",
    "getUserMedia",
    "Worker",
    "RTCRtpScriptTransform",
    "createEncodedStreams_sender",
    "createEncodedStreams_receiver",
  ];
  return names.map((name) => ({
    probe: name,
    node: (nodeProbes[name] && nodeProbes[name].status) || "unsupported",
    chrome_headless:
      (chromeProbes[name] && chromeProbes[name].status) ||
      (chromeBlock.status === "fail" ? "fail" : "unsupported"),
    pywebview_wkwebview: "manual",
  }));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
