import { createApp } from "./app.js";

if (!process.env.PAYMENTS_LOG_PATH) {
  process.env.PAYMENTS_LOG_PATH = "/tmp/neonlive-payments.jsonl";
}
if (!process.env.RUNTIME_STATE_PATH) {
  process.env.RUNTIME_STATE_PATH = "/tmp/neonlive-runtime-state.json";
}

const app = createApp({
  paymentsLogPath: process.env.PAYMENTS_LOG_PATH,
});

interface AppwriteReq {
  method?: string;
  url?: string;
  scheme?: string;
  host?: string;
  port?: number;
  path?: string;
  queryString?: string;
  headers?: Record<string, string | string[] | undefined>;
  bodyText?: string;
  bodyBinary?: Buffer | Uint8Array;
}

interface AppwriteRes {
  text: (body: string, statusCode?: number, headers?: Record<string, string>) => unknown;
  binary: (bytes: Buffer, statusCode?: number, headers?: Record<string, string>) => unknown;
}

interface AppwriteContext {
  req: AppwriteReq;
  res: AppwriteRes;
  error?: (msg: unknown) => void;
}

export default async function main({ req, res, error }: AppwriteContext) {
  try {
    const method = (req.method || "GET").toUpperCase();
    const hdrs = new Headers();
    const rawHeaders = req.headers || {};
    for (const [k, v] of Object.entries(rawHeaders)) {
      if (Array.isArray(v)) {
        for (const item of v) {
          if (typeof item === "string") hdrs.append(k, item);
        }
      } else if (typeof v === "string") {
        hdrs.set(k, v);
      }
    }

    const hostHeader = hdrs.get("host") || req.host || "neonlive.appwrite.network";
    const scheme = req.scheme || "https";
    const reqPath = req.path || "/";
    const qs = req.queryString ? `?${req.queryString.replace(/^\?/, "")}` : "";
    const fullUrl =
      req.url && req.url.startsWith("http")
        ? req.url
        : `${scheme}://${hostHeader}${reqPath}${qs}`;

    let body: string | Uint8Array | undefined;
    if (method !== "GET" && method !== "HEAD") {
      if (req.bodyBinary && req.bodyBinary.length > 0) {
        body = new Uint8Array(req.bodyBinary);
      } else if (typeof req.bodyText === "string" && req.bodyText.length > 0) {
        body = req.bodyText;
      }
    }

    const webReq = new Request(fullUrl, {
      method,
      headers: hdrs,
      body,
    });

    const resp = await app.fetch(webReq);
    const outHeaders: Record<string, string> = {};
    resp.headers.forEach((val, key) => {
      const lk = key.toLowerCase();
      if (lk !== "content-length" && lk !== "transfer-encoding" && lk !== "content-encoding") {
        outHeaders[key] = val;
      }
    });

    const buf = Buffer.from(await resp.arrayBuffer());
    const ct = (resp.headers.get("content-type") || "").toLowerCase();
    if (
      ct.includes("application/json") ||
      ct.startsWith("text/") ||
      ct.includes("application/xml") ||
      buf.length === 0
    ) {
      return res.text(buf.toString("utf8"), resp.status, outHeaders);
    }
    return res.binary(buf, resp.status, outHeaders);
  } catch (err) {
    if (error) error(err);
    return res.text(
      JSON.stringify({
        error: "Internal Server Error",
        message: err instanceof Error ? err.message : String(err),
      }),
      500,
      { "content-type": "application/json; charset=utf-8" }
    );
  }
}
