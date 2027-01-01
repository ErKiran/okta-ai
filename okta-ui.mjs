// A local web page for the Okta agent. Only this computer can open it.
// Run: node --env-file=.env okta-ui.mjs   then open http://localhost:3000
import http from "node:http";
import { readFileSync } from "node:fs";
import { investigate, MODEL } from "./okta-agent.mjs";

const PORT = Number(process.env.UI_PORT ?? 3000);
const allowedHosts = new Set([`localhost:${PORT}`, `127.0.0.1:${PORT}`]);
const escapeHtml = (s) => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
const page = readFileSync(new URL("./okta-ui.html", import.meta.url), "utf8").replace("{{MODEL}}", () => escapeHtml(MODEL));

async function readJson(req) {
  let text = "";
  for await (const chunk of req) {
    text += chunk;
    if (text.length > 200_000) throw new Error("Request too large");
  }
  return JSON.parse(text);
}

const server = http.createServer(async (req, res) => {
  // Other websites open in your browser must not be able to query your logs through this server.
  const origin = req.headers.origin;
  if (!allowedHosts.has(req.headers.host) || (origin && !allowedHosts.has(origin.replace("http://", "")))) {
    return res.writeHead(403).end("Forbidden");
  }
  if (req.method === "GET" && req.url === "/") {
    return res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" }).end(page);
  }
  if (req.method !== "POST" || req.url !== "/ask" || !req.headers["content-type"]?.startsWith("application/json")) {
    return res.writeHead(404).end("Not found");
  }

  let question, history;
  try {
    const body = await readJson(req);
    question = String(body.question ?? "").trim();
    history = (Array.isArray(body.history) ? body.history : [])
      .filter((m) => ["user", "assistant"].includes(m?.role) && typeof m.content === "string")
      .slice(-6)
      .map(({ role, content }) => ({ role, content }));
    if (!question) throw new Error("Empty question");
  } catch (err) {
    return res.writeHead(400).end(err.message);
  }

  // Send one line of JSON per step, so the page can show progress as it happens.
  res.writeHead(200, { "Content-Type": "application/x-ndjson", "Cache-Control": "no-store" });
  const send = (data) => res.write(`${JSON.stringify(data)}\n`);
  const stop = new AbortController();
  res.on("close", () => stop.abort()); // the Stop button closes the connection
  try {
    const result = await investigate(question, {
      history,
      signal: stop.signal,
      onStep: (step) => send({ kind: "step", ...step }),
    });
    send({ kind: "answer", ...result });
  } catch (err) {
    if (!stop.signal.aborted) send({ kind: "error", message: err.cause?.message || err.message });
  }
  res.end();
});

server.on("error", (err) => {
  console.error(err.code === "EADDRINUSE" ? `Port ${PORT} is in use. Set UI_PORT in .env to another number.` : err.message);
  process.exit(1);
});
server.listen(PORT, "127.0.0.1", () => console.log(`Open http://localhost:${PORT}  (model: ${MODEL}, Ctrl+C to stop)`));