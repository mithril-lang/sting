// sting host launcher. Generated host glue. No scan logic lives here.
// The canonical scanner is the .mith package compiled to lib.mjs beside this
// file. This launcher supplies only the host and transport functions the
// package declares: prompting, stdout, synchronous HTTP via curl,
// approval-ledger persistence, config reads, file writes, and the loopback
// viewer HTTP server used by --serve.
//
// Redirect policy: redirects are returned as-is. curl is invoked with -q
// first (so rc files are ignored), without -L, with --max-redirs 0, and
// restricted to the http and https protocols, so a 3xx response reaches the
// scanner unchanged and no approved scope is ever widened by following a
// redirect to another origin.
//
// LLM (BYOK): llmChat posts to the configured base/chat/completions endpoint
// via curl. The API key is read by the host from a named environment variable,
// written only to a 0600 header file removed after the call, and never appears
// in curl argv, stdout, stderr, reports, or scan.json.
// Failure policy: a transport failure (timeout, size cap, unreachable host,
// or curl error) returns a synthetic 599 response with an empty body and a
// sting-transport-error header. The scanner records that response and keeps
// crawling other queued pages. A non-2xx provider response is recorded as a
// status-only llm error with an empty body so provider error text never reaches
// reports or stdout. Only non-GET requests are refused, and they
// are refused before any network call.
//
// Approval ledger: appendApproval records one JSON object per line in the
// ledger file ($STING_APPROVALS_FILE, default ~/.config/sting/approvals.jsonl).
// resolveApproval reads the file and succeeds only when the id exists, the
// stored mode matches the requested mode, the requested cap fits the stored
// cap, and the requested URL sits inside the stored target asset. Unknown ids
// never resolve.
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { StringDecoder } from "node:string_decoder";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const lib = await import(path.join(HERE, "lib.mjs"));

const MAX_BODY_BYTES = 2 * 1024 * 1024;
const REQUEST_TIMEOUT_SECONDS = 15;
const NL = String.fromCharCode(10);
const CR = String.fromCharCode(13);
const CRNL = CR + NL;

function approvalsFile() {
  const configured = process.env.STING_APPROVALS_FILE;
  if (configured) return configured;
  return path.join(os.homedir(), ".config", "sting", "approvals.jsonl");
}

function readApprovals() {
  let text;
  try {
    text = fs.readFileSync(approvalsFile(), "utf8");
  } catch {
    return [];
  }
  const records = [];
  for (const line of text.split(NL)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      records.push(JSON.parse(trimmed));
    } catch {
      // A malformed ledger line never grants approval.
    }
  }
  return records;
}

function appendApprovalRecord(record) {
  const file = approvalsFile();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const id = "appr-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 10);
  const stored = { id, target: record.target, mode: record.mode, "max-pages": record["max-pages"] };
  fs.appendFileSync(file, JSON.stringify(stored) + NL, "utf8");
  return id;
}

// The scanner compares origins with an explicit port, so https://host/ is https://host:443.
function originWithPort(parsed) {
  const port = parsed.port || (parsed.protocol === "https:" ? "443" : "80");
  return parsed.protocol + "//" + parsed.hostname + ":" + port;
}

function assetForTarget(target) {
  const parsed = new URL(target);
  const origin = originWithPort(parsed);
  let assetPath = parsed.pathname || "/";
  if (!assetPath.endsWith("/")) {
    const lastSegment = assetPath.slice(assetPath.lastIndexOf("/") + 1);
    const looksLikeDirectory = !lastSegment.includes(".") || assetPath.endsWith("/");
    assetPath = looksLikeDirectory ? assetPath + "/" : assetPath;
  }
  return { origin, path: assetPath };
}

function urlInsideAsset(url, asset) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (originWithPort(parsed) !== asset.origin) return false;
  let pathname;
  let assetPath;
  try {
    pathname = decodeURIComponent(parsed.pathname || "/");
    assetPath = decodeURIComponent(asset.path || "/");
  } catch {
    return false;
  }
  if (assetPath === "/") return true;
  if (pathname === assetPath) return true;
  const prefix = assetPath.endsWith("/") ? assetPath : assetPath + "/";
  if (pathname.startsWith(prefix)) return true;
  if (assetPath.endsWith("/") && pathname === assetPath.slice(0, -1)) return true;
  return false;
}


function llmEnv() {
  const picked = {};
  const read = (name) => {
    const value = process.env[name];
    return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined;
  };
  const provider = read("STING_LLM_PROVIDER");
  const model = read("STING_LLM_MODEL");
  const baseUrl = read("STING_LLM_BASE_URL");
  const keyEnv = read("STING_LLM_API_KEY_ENV");
  const visibility = read("STING_LLM_APP_VISIBILITY");
  if (provider !== undefined) picked["llm-provider"] = provider.toLowerCase();
  if (model !== undefined) picked["llm-model"] = model;
  if (baseUrl !== undefined) picked["llm-base-url"] = baseUrl;
  if (keyEnv !== undefined) picked["llm-api-key-env"] = keyEnv;
  if (visibility !== undefined) picked["llm-app-visibility"] = visibility;
  return picked;
}

function llmKeyPresent(candidateName) {
  const out = {};
  const present = (name) => typeof process.env[name] === "string" && process.env[name].trim() !== "";
  for (const name of ["STING_LLM_PROVIDER", "STING_LLM_MODEL", "STING_LLM_BASE_URL", "STING_LLM_API_KEY_ENV", "STING_LLM_API_KEY", "OPENROUTER_API_KEY"]) {
    if (present(name)) out[name] = true;
  }
  const candidates = [];
  if (typeof candidateName === "string" && candidateName.trim() !== "") candidates.push(candidateName.trim());
  const namedByEnv = process.env.STING_LLM_API_KEY_ENV;
  if (typeof namedByEnv === "string" && namedByEnv.trim() !== "") candidates.push(namedByEnv.trim());
  for (const name of candidates) {
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) && present(name)) out[name] = true;
  }
  return out;
}


function targetAuthEnv() {
  const picked = {};
  const read = (name) => {
    const value = process.env[name];
    return typeof value === "string" && value.trim() !== "" ? value.trim() : undefined;
  };
  const bearerEnv = read("STING_TARGET_AUTH_BEARER_ENV");
  const cookieEnv = read("STING_TARGET_AUTH_COOKIE_ENV");
  if (bearerEnv !== undefined) picked["target-auth-bearer-env"] = bearerEnv;
  if (cookieEnv !== undefined) picked["target-auth-cookie-env"] = cookieEnv;
  return picked;
}

function targetAuthValuePresent(name) {
  const value = process.env[name];
  return typeof value === "string" && value.trim() !== "" && !/[\u0000-\u001F\u007F]/.test(value);
}

function targetAuthKeyPresent(bearerName, cookieName) {
  const out = {};
  const present = (name) => typeof process.env[name] === "string" && process.env[name].trim() !== "";
  for (const name of ["STING_TARGET_AUTH_BEARER_ENV", "STING_TARGET_AUTH_COOKIE_ENV"]) {
    if (present(name)) out[name] = true;
  }
  const candidates = [];
  for (const candidate of [bearerName, cookieName]) {
    if (typeof candidate === "string" && candidate.trim() !== "") candidates.push(candidate.trim());
  }
  const namedFromEnv = [process.env.STING_TARGET_AUTH_BEARER_ENV, process.env.STING_TARGET_AUTH_COOKIE_ENV];
  for (const candidate of namedFromEnv) {
    if (typeof candidate === "string" && candidate.trim() !== "") candidates.push(candidate.trim());
  }
  for (const name of candidates) {
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) && targetAuthValuePresent(name)) out[name] = true;
  }
  return out;
}
function llmChatHost(request) {
  const fail = (code) => ({ status: 599, headers: { "sting-llm-error": code }, body: "", "llm-error": code });
  if (!request || typeof request !== "object") return fail("llm-unavailable");
  const provider = String(request.provider || "").trim().toLowerCase();
  const model = String(request.model || "").trim();
  const baseUrl = String(request["base-url"] || "").trim();
  const keyEnvName = String(request["api-key-env"] || "").trim();
  if (!provider || !model || !baseUrl || !keyEnvName) return fail("llm-config-invalid");
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(keyEnvName)) return fail("llm-config-invalid");
  const apiKey = process.env[keyEnvName];
  if (typeof apiKey !== "string" || apiKey.trim() === "") return fail("llm-key-missing");
  let url;
  try {
    const parsed = new URL(baseUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return fail("llm-config-invalid");
    const hostName = parsed.hostname.toLowerCase();
    const isLoopback = hostName === "127.0.0.1" || hostName === "localhost" || hostName === "::1";
    if (parsed.protocol === "http:" && !isLoopback) return fail("llm-config-invalid");
    url = parsed.href.replace(/\/+$/, "") + "/chat/completions";
  } catch {
    return fail("llm-config-invalid");
  }
  let payload;
  try {
    payload = JSON.stringify({ model, messages: Array.isArray(request.messages) ? request.messages : [] });
  } catch {
    return fail("llm-config-invalid");
  }
  const headersToSend = {};
  const extra = request.headers && typeof request.headers === "object" ? request.headers : {};
  for (const key of Object.keys(extra)) {
    if (key === "Authorization") continue;
    if (typeof extra[key] === "string" && !/[\r\n]/.test(extra[key])) headersToSend[key] = extra[key];
  }
  if (provider === "openrouter") {
    if (!headersToSend["HTTP-Referer"]) headersToSend["HTTP-Referer"] = "https://mithril.fund";
    if (!headersToSend["X-OpenRouter-Title"]) headersToSend["X-OpenRouter-Title"] = "Mithril Agent - Sting";
    if (!headersToSend["X-OpenRouter-Categories"]) headersToSend["X-OpenRouter-Categories"] = "cli-agent,security";
    const visibility = process.env.STING_LLM_APP_VISIBILITY;
    if (typeof visibility === "string" && visibility.trim() === "hidden") {
      headersToSend["X-OpenRouter-App-Visibility"] = "hidden";
    }
  }
  const headerLines = ["Content-Type: application/json", "Authorization: Bearer " + apiKey, ...Object.entries(headersToSend).map(([k, v]) => k + ": " + v)];
  const tmpFile = path.join(os.tmpdir(), "sting-llm-" + process.pid + "-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 10) + ".hdr");
  try {
    fs.writeFileSync(tmpFile, headerLines.join(NL) + NL, { encoding: "utf8", mode: 0o600 });
    try { fs.chmodSync(tmpFile, 0o600); } catch {}
  } catch {
    return fail("llm-unavailable");
  }
  const args = ["-q", "-sS", "--max-redirs", "0", "--proto", "=http,https", "--proto-redir", "=http,https", "--max-time", String(REQUEST_TIMEOUT_SECONDS), "--max-filesize", String(MAX_BODY_BYTES), "-X", "POST", "-H", "@" + tmpFile, "--data-binary", payload, "-D", "-", "-o", "-", "-w", NL + "__sting_status__:%{http_code}", "--", url];
  let result;
  try {
    result = spawnSync("curl", args, { encoding: "utf8", maxBuffer: MAX_BODY_BYTES * 4 + 1024 * 1024 });
  } finally {
    try { fs.unlinkSync(tmpFile); } catch {}
  }
  if (!result || result.error || result.status !== 0) return fail("llm-unavailable");
  const stdout = String(result.stdout || "");
  const marker = NL + "__sting_status__:";
  const markerIndex = stdout.lastIndexOf(marker);
  if (markerIndex < 0) return fail("llm-unavailable");
  const status = Number.parseInt(stdout.slice(markerIndex + marker.length).trim(), 10);
  const headAndBody = stdout.slice(0, markerIndex);
  const headerEnd = headAndBody.indexOf(CRNL + CRNL);
  const bodyStart = headerEnd >= 0 ? headerEnd + 4 : 0;
  const headers = {};
  if (headerEnd >= 0) {
    for (const line of headAndBody.slice(0, headerEnd).split(CRNL)) {
      const colon = line.indexOf(":");
      if (colon <= 0) continue;
      headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
    }
  }
  let body = headAndBody.slice(bodyStart);
  if (body.length > MAX_BODY_BYTES) body = body.slice(0, MAX_BODY_BYTES);
  if (!(status >= 200 && status < 300)) {
    return { status, headers, body: "", "llm-error": "provider HTTP " + String(status) + " (body omitted)" };
  }
  return { status, headers, body };
}

const transport = {
  resolveApproval(id, url, mode, maxPages) {
    const record = readApprovals().find((entry) => entry && entry.id === id);
    if (!record) return { ok: false };
    if (record.mode !== mode) return { ok: false };
    const storedCap = record["max-pages"];
    if (!Number.isInteger(storedCap) || !Number.isInteger(maxPages)) return { ok: false };
    if (maxPages < 1 || maxPages > storedCap || storedCap > 500) return { ok: false };
    let asset;
    try {
      asset = assetForTarget(String(record.target));
    } catch {
      return { ok: false };
    }
    if (!urlInsideAsset(String(url), asset)) return { ok: false };
    return { ok: true, mode: record.mode, "max-pages": storedCap, assets: [asset] };
  },
  httpGet(request) {
    if (!request || request.method !== "GET") {
      throw new Error("Requested method is outside the approved scope.");
    }
    let url;
    let parsed;
    try {
      parsed = new URL(String(request.url));
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("unsupported protocol");
      }
      url = parsed.href;
    } catch {
      return {
        status: 599,
        headers: { "sting-transport-error": "invalid-url" },
        body: "",
      };
    }
    let headerFile = null;
    const descriptor = request["target-auth"];
    if (descriptor && typeof descriptor === "object") {
      if ((parsed.username !== "" && parsed.username !== undefined) || (parsed.password !== "" && parsed.password !== undefined)) {
        return { status: 599, headers: { "sting-transport-error": "target-auth-invalid" }, body: "" };
      }
      if (parsed.protocol === "http:") {
        const hn = String(parsed.hostname || "").toLowerCase();
        if (hn !== "127.0.0.1" && hn !== "localhost" && hn !== "::1" && hn !== "[::1]") {
          return { status: 599, headers: { "sting-transport-error": "target-auth-invalid" }, body: "" };
        }
      }
    }
    let headerArgs = [];
    if (descriptor && typeof descriptor === "object") {
      const lines = [];
      const specs = [
        { name: descriptor["bearer-env"], header: "Authorization: Bearer " },
        { name: descriptor["cookie-env"], header: "Cookie: " },
      ];
      let authError = null;
      for (const spec of specs) {
        const name = typeof spec.name === "string" ? spec.name.trim() : "";
        if (name === "") continue;
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) { authError = "target-auth-invalid"; break; }
        const value = process.env[name];
        if (typeof value !== "string" || value.trim() === "" || /[\u0000-\u001F\u007F]/.test(value)) { authError = "target-auth-missing"; break; }
        lines.push(spec.header + value);
      }
      if (authError) {
        return { status: 599, headers: { "sting-transport-error": authError }, body: "" };
      }
      if (lines.length > 0) {
        headerFile = path.join(os.tmpdir(), "sting-target-auth-" + process.pid + "-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 10) + ".hdr");
        try {
          fs.writeFileSync(headerFile, lines.join(NL) + NL, { encoding: "utf8", mode: 0o600, flag: "wx" });
          try { fs.chmodSync(headerFile, 0o600); } catch {}
        } catch {
          try { fs.unlinkSync(headerFile); } catch {}
          return { status: 599, headers: { "sting-transport-error": "target-auth-missing" }, body: "" };
        }
        headerArgs = ["-H", "@" + headerFile];
      }
    }
    const args = [
      "-q",
      "-sS",
      "--max-redirs", "0",
      "--proto", "=http,https",
      "--proto-redir", "=http,https",
      "--max-time", String(REQUEST_TIMEOUT_SECONDS),
      "--max-filesize", String(MAX_BODY_BYTES),
      "-A", "sting/1.0",
      ...headerArgs,
      "-D", "-",
      "-o", "-",
      "-w", NL + "__sting_status__:%{http_code}",
      "--",
      url,
    ];
    let result;
    try {
      result = spawnSync("curl", args, { encoding: "utf8", maxBuffer: MAX_BODY_BYTES * 4 + 1024 * 1024 });
    } finally {
      if (headerFile) { try { fs.unlinkSync(headerFile); } catch {} }
    }
    if (result.error || result.status !== 0) {
      return {
        status: 599,
        headers: { "sting-transport-error": "request-failed" },
        body: "",
      };
    }
    const stdout = String(result.stdout || "");
    const marker = NL + "__sting_status__:";
    const markerIndex = stdout.lastIndexOf(marker);
    if (markerIndex < 0) {
      return {
        status: 599,
        headers: { "sting-transport-error": "malformed-response" },
        body: "",
      };
    }
    const status = Number.parseInt(stdout.slice(markerIndex + marker.length).trim(), 10);
    const headAndBody = stdout.slice(0, markerIndex);
    const headerEnd = headAndBody.indexOf(CRNL + CRNL);
    const bodyStart = headerEnd >= 0 ? headerEnd + 4 : 0;
    const headers = {};
    if (headerEnd >= 0) {
      for (const line of headAndBody.slice(0, headerEnd).split(CRNL)) {
        const colon = line.indexOf(":");
        if (colon <= 0) continue;
        const name = line.slice(0, colon).trim().toLowerCase();
        const value = line.slice(colon + 1).trim();
        if (Object.hasOwn(headers, name)) {
          const existing = headers[name];
          headers[name] = Array.isArray(existing) ? [...existing, value] : [existing, value];
        } else {
          headers[name] = value;
        }
      }
    }
    let body = headAndBody.slice(bodyStart);
    if (body.length > MAX_BODY_BYTES) body = body.slice(0, MAX_BODY_BYTES);
    return { status, headers, body };
  },
  llmChat: llmChatHost,
};

let stdinLeftover = "";
let stdinEof = false;
const stdinDecoder = new StringDecoder("utf8");
const stdinWaitCell = new Int32Array(new SharedArrayBuffer(4));
function promptSync(question) {
  process.stderr.write(String(question));
  const buffer = Buffer.alloc(4096);
  let acc = stdinLeftover;
  stdinLeftover = "";
  for (;;) {
    const newline = acc.indexOf(NL);
    if (newline >= 0) {
      let line = acc.slice(0, newline);
      stdinLeftover = acc.slice(newline + 1);
      if (line.endsWith(CR)) line = line.slice(0, -1);
      return line;
    }
    if (stdinEof) {
      return acc.endsWith(CR) ? acc.slice(0, -1) : acc;
    }
    let bytesRead;
    try {
      bytesRead = fs.readSync(0, buffer, 0, buffer.length, null);
    } catch (error) {
      if (error && error.code === "EAGAIN") {
        Atomics.wait(stdinWaitCell, 0, 0, 10);
        continue;
      }
      stdinEof = true;
      continue;
    }
    if (bytesRead === 0) {
      stdinEof = true;
      acc += stdinDecoder.end();
      continue;
    }
    acc += stdinDecoder.write(buffer.subarray(0, bytesRead));
  }
}

function parseRunsDir(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--runs-dir" && i + 1 < argv.length) return argv[i + 1];
    if (argv[i].startsWith("--runs-dir=")) return argv[i].slice("--runs-dir=".length);
  }
  return "runs";
}

function parseServePort(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--port" && i + 1 < argv.length) return Number.parseInt(argv[i + 1], 10);
    if (argv[i].startsWith("--port=")) return Number.parseInt(argv[i].slice("--port=".length), 10);
  }
  return 0;
}

function makeRunsHost(runsDir) {
  return {
    listRuns() {
      try {
        return fs.readdirSync(runsDir, { withFileTypes: true })
          .filter((entry) => entry.isDirectory())
          .map((entry) => entry.name)
          .sort();
      } catch {
        return [];
      }
    },
    readRunReport(id) {
      const safe = String(id).replace(/[^A-Za-z0-9._-]/g, "");
      if (!safe || safe !== String(id)) return undefined;
      try {
        const text = fs.readFileSync(path.join(runsDir, safe, "report.json"), "utf8");
        const plain = JSON.parse(text);
        // report.json uses plain keys. The viewer expects the internal
        // slash-keyed document, so map the plain shape back.
        const coverage = plain.coverage || {};
        const catalog = plain.catalog || {};
        return {
          "report/version": plain.version,
          "report/product": plain.product,
          "report/engine": plain.engine,
          "report/target": plain.target,
          "report/started-at": plain["started-at"],
          "report/method": plain.method,
          "report/collection-state": plain.collection_state,
          "report/coverage": {
            "attempted-pages": coverage.attempted_pages,
            "fetched-pages": coverage.fetched_pages,
            "transport-failures": coverage.transport_failures,
            "queued-unattempted": coverage.queued_unattempted,
            "queue-drained": coverage.queue_drained,
            "max-pages": coverage.max_pages,
          },
          "report/urls": plain.urls,
          "report/limitations": plain.limitations,
          "report/counts": plain.counts,
          "report/total": plain.total,
          "report/findings": plain.findings,
          "report/catalog": { version: catalog.version, "last-updated": catalog.last_updated },
          "report/llm-summary": plain.llm_summary || undefined,
          "report/target-auth-bearer-env": plain.target_auth_bearer_env || undefined,
          "report/target-auth-cookie-env": plain.target_auth_cookie_env || undefined,
        };
      } catch {
        return undefined;
      }
    },
  };
}

function viewerHostAllowed(req, server) {
  const host = String((req.headers && req.headers.host) || "").trim().toLowerCase();
  const match = /^(127\.0\.0\.1|localhost)(?::(\d+))?$/.exec(host);
  if (!match) return false;
  const address = server.address();
  if (address && typeof address === "object") {
    if (match[2] !== String(address.port)) return false;
  }
  return true;
}

function startViewer(runsDir, port) {
  const runsHost = makeRunsHost(runsDir);
  const server = http.createServer((req, res) => {
    if (!viewerHostAllowed(req, server)) {
      res.writeHead(403, { "content-type": "text/plain; charset=utf-8" });
      res.end("forbidden host");
      return;
    }
    const rawUrl = req.url || "/";
    const pathname = rawUrl.split("?")[0];
    let outcome;
    try {
      outcome = lib.handleViewerRequest(runsHost, pathname);
    } catch {
      res.writeHead(500, { "content-type": "text/plain; charset=utf-8" });
      res.end("internal error");
      return;
    }
    const status = outcome && Number.isInteger(outcome.status) ? outcome.status : 200;
    const body = outcome && typeof outcome.body === "string" ? outcome.body : "";
    res.writeHead(status, { "content-type": "text/html; charset=utf-8" });
    res.end(body);
  });
  server.on("error", (error) => {
    process.stderr.write("sting viewer: " + String(error && error.message ? error.message : error) + NL);
    process.exit(1);
  });
  server.listen(port, "127.0.0.1");
  return server;
}

const argv = process.argv.slice(2);
const host = {
  prompt: promptSync,
  write(text) {
    process.stdout.write(String(text));
  },
  appendApproval: appendApprovalRecord,
  nowMs() {
    return Date.now();
  },
  nowISO() {
    return new Date().toISOString();
  },
  writeFile(filePath, content) {
    const target = String(filePath);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, String(content), "utf8");
  },
  llmEnv,
  llmKeyPresent,
  targetAuthEnv,
  targetAuthKeyPresent,
  loadConfigText(filePath) {
    try {
      return fs.readFileSync(String(filePath), "utf8");
    } catch {
      return "";
    }
  },
};

try {
  const result = lib.runMain(host, argv, transport, lib.catalogData());
  if (result && result.error) {
    process.stderr.write("sting: " + String(result.error) + NL);
    process.exit(1);
  }
  if (result && Number.isInteger(result["exit-code"]) && result["exit-code"] !== 0) {
    process.exit(result["exit-code"]);
  }
  if (result && result.mode === "serve") {
    const server = startViewer(String(result["runs-dir"] || parseRunsDir(argv)), Number(result.port) || parseServePort(argv));
    server.on("listening", () => {
      const address = server.address();
      const actualPort = address && typeof address === "object" ? address.port : result.port;
      process.stdout.write("sting viewer listening on http://127.0.0.1:" + actualPort + "/" + NL);
    });
  }
} catch (error) {
  process.stderr.write("sting: " + String(error && error.message ? error.message : error) + NL);
  process.exit(1);
}
