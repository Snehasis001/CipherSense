const http = require("http");
const fs = require("fs");
const path = require("path");
const { URL } = require("url");
const { request: httpRequest } = require("http");

const HOST = "127.0.0.1";
const DEFAULT_PORT = Number(process.env.PORT || 5173);
const ROOT = __dirname;
const ENTRY_FILE = "ciphersense_prototype.html";
const BACKEND_HOST = process.env.BACKEND_HOST || "127.0.0.1";
const BACKEND_PORT = Number(process.env.BACKEND_PORT || 8000);

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".svg": "image/svg+xml",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8"
};

function sendFile(res, filePath) {
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not found");
      return;
    }

    const ext = path.extname(filePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || "application/octet-stream";
    res.writeHead(200, { "Content-Type": contentType });
    res.end(data);
  });
}

function proxyToBackend(req, res, pathnameAndQuery) {
  const options = {
    hostname: BACKEND_HOST,
    port: BACKEND_PORT,
    path: pathnameAndQuery,
    method: req.method,
    headers: {
      ...req.headers,
      host: `${BACKEND_HOST}:${BACKEND_PORT}`
    }
  };

  const proxyReq = httpRequest(options, (proxyRes) => {
    res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
    proxyRes.pipe(res, { end: true });
  });

  proxyReq.on("error", () => {
    res.writeHead(503, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify({
      error: "backend_unreachable",
      message: "Scanner backend is not running on 127.0.0.1:8000. Start it with: npm run backend"
    }));
  });

  if (["POST", "PUT", "PATCH"].includes(req.method || "")) {
    req.pipe(proxyReq, { end: true });
  } else {
    proxyReq.end();
  }
}

const server = http.createServer((req, res) => {
  const parsedUrl = new URL(req.url, `http://${HOST}:${DEFAULT_PORT}`);
  let requestedPath = decodeURIComponent(parsedUrl.pathname);

  if (requestedPath.startsWith("/api/")) {
    proxyToBackend(req, res, `${parsedUrl.pathname}${parsedUrl.search}`);
    return;
  }

  if (requestedPath === "/") {
    sendFile(res, path.join(ROOT, ENTRY_FILE));
    return;
  }

  requestedPath = requestedPath.replace(/^\/+/, "");
  const safePath = path.normalize(requestedPath).replace(/^(\.\.[/\\])+/, "");
  const filePath = path.join(ROOT, safePath);

  fs.stat(filePath, (err, stats) => {
    if (!err && stats.isFile()) {
      sendFile(res, filePath);
      return;
    }

    // Fallback: always serve the main demo page if route/file does not exist.
    sendFile(res, path.join(ROOT, ENTRY_FILE));
  });
});

server.on("error", (err) => {
  if (err && err.code === "EADDRINUSE") {
    console.error(`Port ${DEFAULT_PORT} is already in use on ${HOST}.`);
    console.error("Close the running instance, or run with a custom port:");
    console.error("PowerShell: $env:PORT=5174; npm run dev");
    process.exit(1);
    return;
  }
  throw err;
});

server.listen(DEFAULT_PORT, HOST, () => {
  console.log(`CipherSense dev server running at http://${HOST}:${DEFAULT_PORT}`);
  console.log(`Serving: ${path.join(ROOT, ENTRY_FILE)}`);
  console.log(`Proxying API -> http://${BACKEND_HOST}:${BACKEND_PORT}`);
});
