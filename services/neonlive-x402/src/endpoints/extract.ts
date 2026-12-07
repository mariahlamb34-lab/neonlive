import * as cheerio from "cheerio";
import TurndownService from "turndown";
import { sanitizeQueryScalar } from "../config.js";
import { safeFetchWithRedirects } from "../ssrf.js";
import { InputValidationError } from "./tokenRisk.js";

const turndown = new TurndownService({
  headingStyle: "atx",
  codeBlockStyle: "fenced",
  bulletListMarker: "-",
});

function countWords(text: string): number {
  const trimmed = text.trim();
  if (!trimmed) return 0;
  return trimmed.split(/\s+/).length;
}

async function probeLlmsTxt(finalUrl: string): Promise<{
  checked: boolean;
  present: boolean;
  url: string;
  http_status: number | null;
  preview: string | null;
}> {
  const origin = new URL(finalUrl).origin;
  const llmsUrl = `${origin}/llms.txt`;
  try {
    const res = await safeFetchWithRedirects(llmsUrl, {
      method: "GET",
      maxRedirects: 3,
      timeoutMs: 4000,
      maxBytes: 16384,
      headers: { Accept: "text/plain, text/markdown, */*" },
    });
    const contentType = (res.headers["content-type"] || "").toLowerCase();
    const rawText = Buffer.from(res.bodyBytes).toString("utf8").trim();
    const looksText =
      res.status === 200 &&
      rawText.length > 0 &&
      !rawText.slice(0, 100).toLowerCase().startsWith("<!doctype html") &&
      !rawText.slice(0, 100).toLowerCase().startsWith("<html") &&
      (contentType.includes("text/") || contentType.includes("markdown") || contentType === "");

    return {
      checked: true,
      present: looksText,
      url: llmsUrl,
      http_status: res.status,
      preview: looksText ? rawText.slice(0, 500) : null,
    };
  } catch {
    return {
      checked: true,
      present: false,
      url: llmsUrl,
      http_status: null,
      preview: null,
    };
  }
}

export async function extractUrlToMarkdown(rawUrl?: string) {
  const cleanedUrl = sanitizeQueryScalar(rawUrl);
  if (!cleanedUrl) {
    throw new InputValidationError("missing_url", "Query parameter 'url' is required");
  }

  const fetched = await safeFetchWithRedirects(cleanedUrl, {
    method: "GET",
    maxRedirects: 5,
    timeoutMs: 12000,
    maxBytes: 2 * 1024 * 1024,
  });

  const llmsTxtPromise = probeLlmsTxt(fetched.finalUrl);

  const contentType = (fetched.headers["content-type"] || "application/octet-stream").toLowerCase();
  const utf8Text = Buffer.from(fetched.bodyBytes).toString("utf8");

  let title: string | null = null;
  let canonicalUrl: string | null = null;
  let description: string | null = null;
  let markdown = "";

  if (contentType.includes("text/html") || contentType.includes("application/xhtml+xml")) {
    const $ = cheerio.load(utf8Text);

    title =
      $("title").first().text().trim() ||
      $('meta[property="og:title"]').attr("content")?.trim() ||
      $("h1").first().text().trim() ||
      null;

    const rawCanonical = $('link[rel="canonical"]').attr("href")?.trim();
    if (rawCanonical) {
      try {
        canonicalUrl = new URL(rawCanonical, fetched.finalUrl).toString();
      } catch {
        canonicalUrl = rawCanonical;
      }
    }

    description =
      $('meta[name="description"]').attr("content")?.trim() ||
      $('meta[property="og:description"]').attr("content")?.trim() ||
      null;

    // Resolve relative links and images to absolute URLs so agents can follow them directly
    $("a[href]").each((_, el) => {
      const href = $(el).attr("href");
      if (href && !href.startsWith("#") && !href.startsWith("javascript:") && !href.startsWith("mailto:")) {
        try {
          $(el).attr("href", new URL(href, fetched.finalUrl).toString());
        } catch {
          // leave as-is
        }
      }
    });
    $("img[src]").each((_, el) => {
      const src = $(el).attr("src");
      if (src && !src.startsWith("data:")) {
        try {
          $(el).attr("src", new URL(src, fetched.finalUrl).toString());
        } catch {
          // leave as-is
        }
      }
    });

    // Remove noise tags
    $("script, style, noscript, iframe, svg, canvas, template").remove();

    // Prefer <main> or <article> when it has substantial content, otherwise use <body>
    let containerHtml = "";
    const mainCandidate = $("main, article, [role='main']").first();
    if (mainCandidate.length > 0 && mainCandidate.text().trim().length >= 120) {
      containerHtml = mainCandidate.html() || "";
    } else {
      $("nav, footer").remove();
      containerHtml = $("body").html() || $.html();
    }

    markdown = turndown
      .turndown(containerHtml)
      .replace(/\n{3,}/g, "\n\n")
      .trim();
  } else if (contentType.includes("application/json") || contentType.includes("+json")) {
    try {
      const parsedJson = JSON.parse(utf8Text);
      markdown = "```json\n" + JSON.stringify(parsedJson, null, 2) + "\n```";
    } catch {
      markdown = "```json\n" + utf8Text.trim() + "\n```";
    }
  } else {
    markdown = utf8Text.replace(/\r\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
    const firstHeading = markdown.match(/^#\s+(.+)$/m);
    if (firstHeading) {
      title = firstHeading[1].trim();
    }
  }

  const MAX_MARKDOWN_CHARS = 100_000;
  let markdownTruncated = fetched.truncated;
  if (markdown.length > MAX_MARKDOWN_CHARS) {
    markdown = markdown.slice(0, MAX_MARKDOWN_CHARS) + "\n\n...[truncated at 100,000 characters]";
    markdownTruncated = true;
  }

  const llmsTxt = await llmsTxtPromise;

  return {
    ok: true,
    requested_url: fetched.requestedUrl,
    final_url: fetched.finalUrl,
    canonical_url: canonicalUrl || fetched.finalUrl,
    http_status: fetched.status,
    content_type: fetched.headers["content-type"] || null,
    title,
    description,
    redirect_chain: fetched.redirectChain,
    byte_count: fetched.bodyBytes.byteLength,
    word_count: countWords(markdown),
    ttfb_ms: fetched.ttfbMs,
    total_ms: fetched.totalMs,
    truncated: markdownTruncated,
    llms_txt: llmsTxt,
    markdown,
    extracted_at: new Date().toISOString(),
  };
}
