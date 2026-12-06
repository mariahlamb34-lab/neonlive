import http from "node:http";
import net from "node:net";
import tls from "node:tls";

export class SsrfBlockedError extends Error {
  public readonly code: string;
  public readonly target: string;

  constructor(code: string, message: string, target: string) {
    super(message);
    this.name = "SsrfBlockedError";
    this.code = code;
    this.target = target;
  }
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".");
  if (parts.length !== 4) {
    throw new Error(`Invalid IPv4: ${ip}`);
  }
  let acc = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      throw new Error(`Invalid IPv4 octet: ${ip}`);
    }
    const n = Number.parseInt(part, 10);
    if (n < 0 || n > 255) {
      throw new Error(`Invalid IPv4 octet range: ${ip}`);
    }
    acc = ((acc << 8) | n) >>> 0;
  }
  return acc >>> 0;
}

function inCidr4(ipInt: number, baseIp: string, prefixLen: number): boolean {
  const baseInt = ipv4ToInt(baseIp);
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) >>> 0 === (baseInt & mask) >>> 0;
}

const BLOCKED_IPV4_CIDRS: Array<[string, number, string]> = [
  ["0.0.0.0", 8, "unspecified_this_network"],
  ["10.0.0.0", 8, "rfc1918_private_10"],
  ["100.64.0.0", 10, "cgnat_shared_space"],
  ["127.0.0.0", 8, "loopback"],
  ["169.254.0.0", 16, "link_local_or_cloud_metadata"],
  ["172.16.0.0", 12, "rfc1918_private_172_16"],
  ["192.0.0.0", 24, "ietf_protocol_assignments"],
  ["192.0.2.0", 24, "test_net_1"],
  ["192.88.99.0", 24, "6to4_relay_anycast"],
  ["192.168.0.0", 16, "rfc1918_private_192_168"],
  ["198.18.0.0", 15, "benchmarking_or_local_tun"],
  ["198.51.100.0", 24, "test_net_2"],
  ["203.0.113.0", 24, "test_net_3"],
  ["224.0.0.0", 4, "multicast"],
  ["240.0.0.0", 4, "reserved_or_broadcast"],
];

function expandIpv6(ip: string): number[] {
  const zoneStripped = ip.split("%")[0].toLowerCase();

  let working = zoneStripped;
  if (working.includes(".")) {
    const lastColon = working.lastIndexOf(":");
    const v4Part = working.slice(lastColon + 1);
    const v4Int = ipv4ToInt(v4Part);
    const hi = ((v4Int >>> 16) & 0xffff).toString(16);
    const lo = (v4Int & 0xffff).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = working.split("::");
  if (halves.length > 2) {
    throw new Error(`Invalid IPv6: ${ip}`);
  }
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  if ((halves.length === 1 && left.length !== 8) || missing < 0) {
    throw new Error(`Invalid IPv6 segment count: ${ip}`);
  }
  const groups = [...left, ...Array(missing).fill("0"), ...right];
  if (groups.length !== 8) {
    throw new Error(`Invalid IPv6 expanded groups: ${ip}`);
  }
  return groups.map((g) => {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) {
      throw new Error(`Invalid IPv6 group: ${g}`);
    }
    return Number.parseInt(g, 16);
  });
}

export function checkIpSafety(ip: string): { safe: boolean; reason?: string } {
  const clean = ip.trim().replace(/^\[|\]$/g, "");
  const version = net.isIP(clean.split("%")[0]);
  if (version === 4) {
    const ipInt = ipv4ToInt(clean);
    for (const [base, prefix, label] of BLOCKED_IPV4_CIDRS) {
      if (inCidr4(ipInt, base, prefix)) {
        return { safe: false, reason: `blocked_ipv4_${label}` };
      }
    }
    return { safe: true };
  }
  if (version === 6) {
    if (clean.includes("%")) {
      return { safe: false, reason: "blocked_ipv6_zone_id" };
    }
    const groups = expandIpv6(clean);
    const allZero = groups.every((g) => g === 0);
    if (allZero) {
      return { safe: false, reason: "blocked_ipv6_unspecified" };
    }
    const isLoopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
    if (isLoopback) {
      return { safe: false, reason: "blocked_ipv6_loopback" };
    }
    const isV4Mapped =
      groups.slice(0, 5).every((g) => g === 0) &&
      (groups[5] === 0xffff || groups[5] === 0x0000);
    const isV4Translated =
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0xffff &&
      groups[5] === 0;
    if (isV4Mapped || isV4Translated) {
      const a = (groups[6] >> 8) & 0xff;
      const b = groups[6] & 0xff;
      const c = (groups[7] >> 8) & 0xff;
      const d = groups[7] & 0xff;
      return checkIpSafety(`${a}.${b}.${c}.${d}`);
    }
    if (groups[0] === 0x0064 && groups[1] === 0xff9b) {
      const a = (groups[6] >> 8) & 0xff;
      const b = groups[6] & 0xff;
      const c = (groups[7] >> 8) & 0xff;
      const d = groups[7] & 0xff;
      const v4Check = checkIpSafety(`${a}.${b}.${c}.${d}`);
      if (!v4Check.safe) {
        return { safe: false, reason: `blocked_ipv6_nat64_${v4Check.reason}` };
      }
    }
    if (groups[0] === 0x2002) {
      const a = (groups[1] >> 8) & 0xff;
      const b = groups[1] & 0xff;
      const c = (groups[2] >> 8) & 0xff;
      const d = groups[2] & 0xff;
      const v4Check = checkIpSafety(`${a}.${b}.${c}.${d}`);
      if (!v4Check.safe) {
        return { safe: false, reason: `blocked_ipv6_6to4_${v4Check.reason}` };
      }
    }
    if ((groups[0] & 0xfe00) === 0xfc00) {
      return { safe: false, reason: "blocked_ipv6_unique_local" };
    }
    if ((groups[0] & 0xffc0) === 0xfe80) {
      return { safe: false, reason: "blocked_ipv6_link_local" };
    }
    if ((groups[0] & 0xff00) === 0xff00) {
      return { safe: false, reason: "blocked_ipv6_multicast" };
    }
    if (groups[0] === 0x2001 && groups[1] === 0x0db8) {
      return { safe: false, reason: "blocked_ipv6_documentation" };
    }
    if (groups[0] === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) {
      return { safe: false, reason: "blocked_ipv6_discard" };
    }
    return { safe: true };
  }
  return { safe: false, reason: "invalid_ip_literal" };
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "instance-data",
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".lan",
  ".corp",
];

interface DohJsonResponse {
  Status?: number;
  Answer?: Array<{ name?: string; type?: number; data?: string }>;
}

const dohCache = new Map<string, { expiresAt: number; ips: string[] }>();

async function resolveAuthoritativeIps(hostname: string): Promise<string[]> {
  const now = Date.now();
  const cached = dohCache.get(hostname);
  if (cached && cached.expiresAt > now) {
    return cached.ips;
  }

  const queryProvider = async (baseUrl: string, recordType: "A" | "AAAA", expectedTypeNum: number): Promise<string[]> => {
    const url = `${baseUrl}?name=${encodeURIComponent(hostname)}&type=${recordType}`;
    const res = await fetch(url, {
      signal: AbortSignal.timeout(4500),
      headers: { Accept: "application/dns-json" },
    });
    if (!res.ok) {
      throw new Error(`DoH HTTP ${res.status}`);
    }
    const json = (await res.json()) as DohJsonResponse;
    if (typeof json.Status === "number" && json.Status !== 0 && json.Status !== 3) {
      throw new Error(`DoH DNS RCODE ${json.Status}`);
    }
    const out: string[] = [];
    for (const ans of json.Answer || []) {
      if (ans.type === expectedTypeNum && typeof ans.data === "string" && net.isIP(ans.data) !== 0) {
        out.push(ans.data.trim());
      }
    }
    return out;
  };

  let ips: string[] = [];
  const providers = [
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
  ];

  for (const provider of providers) {
    try {
      const [v4, v6] = await Promise.all([
        queryProvider(provider, "A", 1),
        queryProvider(provider, "AAAA", 28),
      ]);
      ips = [...new Set([...v4, ...v6])];
      if (ips.length > 0) {
        break;
      }
    } catch {
      // try fallback DoH provider
    }
  }

  if (ips.length > 0) {
    dohCache.set(hostname, { expiresAt: now + 60_000, ips });
  }
  return ips;
}

export interface SafeUrlResolution {
  url: URL;
  hostname: string;
  resolvedIps: string[];
}

export async function assertSafePublicUrl(rawUrl: string): Promise<SafeUrlResolution> {
  if (!rawUrl || typeof rawUrl !== "string" || rawUrl.length > 2048) {
    throw new SsrfBlockedError(
      "invalid_url",
      "URL must be a non-empty string <= 2048 chars",
      String(rawUrl)
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new SsrfBlockedError("invalid_url", "Malformed URL syntax", rawUrl);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfBlockedError(
      "blocked_scheme",
      `Disallowed URL scheme '${parsed.protocol}'; only http: and https: are permitted`,
      rawUrl
    );
  }

  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError(
      "blocked_userinfo",
      "URLs containing embedded credentials (userinfo) are prohibited",
      rawUrl
    );
  }

  const rawHost = parsed.hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!rawHost) {
    throw new SsrfBlockedError("invalid_host", "URL hostname is empty", rawUrl);
  }

  if (BLOCKED_HOSTNAMES.has(rawHost)) {
    throw new SsrfBlockedError(
      "blocked_hostname",
      `Hostname '${rawHost}' is blocked by SSRF policy`,
      rawUrl
    );
  }

  for (const suffix of BLOCKED_HOSTNAME_SUFFIXES) {
    if (rawHost.endsWith(suffix)) {
      throw new SsrfBlockedError(
        "blocked_hostname_suffix",
        `Hostname '${rawHost}' matches internal/reserved suffix '${suffix}'`,
        rawUrl
      );
    }
  }

  if (/^(0x[0-9a-f]+|\d+)$/i.test(rawHost)) {
    throw new SsrfBlockedError(
      "blocked_numeric_host",
      `Numeric/integer hostname '${rawHost}' is disallowed`,
      rawUrl
    );
  }

  const literalIpVersion = net.isIP(rawHost);
  if (literalIpVersion !== 0) {
    const check = checkIpSafety(rawHost);
    if (!check.safe) {
      throw new SsrfBlockedError(
        check.reason || "blocked_ip",
        `Target IP '${rawHost}' is blocked (${check.reason})`,
        rawUrl
      );
    }
    return { url: parsed, hostname: rawHost, resolvedIps: [rawHost] };
  }

  if (!rawHost.includes(".")) {
    throw new SsrfBlockedError(
      "blocked_dotless_host",
      `Dotless internal hostname '${rawHost}' is disallowed`,
      rawUrl
    );
  }

  const resolvedIps = await resolveAuthoritativeIps(rawHost);
  if (resolvedIps.length === 0) {
    throw new SsrfBlockedError(
      "dns_resolution_failed",
      `Could not resolve authoritative public DNS records for '${rawHost}'`,
      rawUrl
    );
  }

  for (const ip of resolvedIps) {
    const check = checkIpSafety(ip);
    if (!check.safe) {
      throw new SsrfBlockedError(
        check.reason || "blocked_resolved_ip",
        `Hostname '${rawHost}' resolved to non-public IP '${ip}' (${check.reason})`,
        rawUrl
      );
    }
  }

  return { url: parsed, hostname: rawHost, resolvedIps };
}

export interface RedirectHop {
  from: string;
  to: string;
  status: number;
}

export interface SafeFetchOptions {
  method?: "GET" | "HEAD";
  headers?: Record<string, string>;
  maxRedirects?: number;
  timeoutMs?: number;
  maxBytes?: number;
}

export interface SafeFetchResult {
  requestedUrl: string;
  finalUrl: string;
  status: number;
  statusText: string;
  headers: Record<string, string>;
  redirectChain: RedirectHop[];
  resolvedIps: string[];
  bodyBytes: Uint8Array;
  truncated: boolean;
  ttfbMs: number;
  totalMs: number;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export async function safeFetchWithRedirects(
  inputUrl: string,
  options: SafeFetchOptions = {}
): Promise<SafeFetchResult> {
  const maxRedirects = options.maxRedirects ?? 5;
  const timeoutMs = options.timeoutMs ?? 10000;
  const maxBytes = options.maxBytes ?? 2 * 1024 * 1024;
  const method = options.method ?? "GET";

  const redirectChain: RedirectHop[] = [];
  let currentUrl = inputUrl;
  let lastResolution: SafeUrlResolution | null = null;
  const overallStart = performance.now();
  let finalTtfbMs = 0;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    lastResolution = await assertSafePublicUrl(currentUrl);

    const hopStart = performance.now();
    const res = await fetch(lastResolution.url.toString(), {
      method,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
      headers: {
        "User-Agent": "NeonLive-x402-Agent/1.0 (+https://neonlive.surge.sh)",
        Accept:
          "text/html,application/xhtml+xml,application/json,text/markdown,text/plain;q=0.9,*/*;q=0.8",
        ...options.headers,
      },
    });
    finalTtfbMs = Math.round(performance.now() - hopStart);

    if (REDIRECT_STATUSES.has(res.status)) {
      const location = res.headers.get("location");
      try {
        await res.body?.cancel();
      } catch {
        // ignore
      }
      if (!location) {
        break;
      }
      if (hop === maxRedirects) {
        throw new SsrfBlockedError(
          "too_many_redirects",
          `Exceeded maximum redirect hops (${maxRedirects})`,
          currentUrl
        );
      }
      const nextUrl = new URL(location, lastResolution.url).toString();
      redirectChain.push({
        from: lastResolution.url.toString(),
        to: nextUrl,
        status: res.status,
      });
      currentUrl = nextUrl;
      continue;
    }

    const chunks: Uint8Array[] = [];
    let totalRead = 0;
    let truncated = false;

    if (res.body && method !== "HEAD") {
      const reader = res.body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            if (totalRead + value.byteLength > maxBytes) {
              const sliceLen = maxBytes - totalRead;
              if (sliceLen > 0) {
                chunks.push(value.subarray(0, sliceLen));
                totalRead += sliceLen;
              }
              truncated = true;
              await reader.cancel();
              break;
            }
            chunks.push(value);
            totalRead += value.byteLength;
          }
        }
      } finally {
        reader.releaseLock();
      }
    }

    const combined = new Uint8Array(totalRead);
    let offset = 0;
    for (const c of chunks) {
      combined.set(c, offset);
      offset += c.byteLength;
    }

    const headersObj: Record<string, string> = {};
    res.headers.forEach((val, key) => {
      headersObj[key.toLowerCase()] = val;
    });

    return {
      requestedUrl: inputUrl,
      finalUrl: lastResolution.url.toString(),
      status: res.status,
      statusText: res.statusText,
      headers: headersObj,
      redirectChain,
      resolvedIps: lastResolution.resolvedIps,
      bodyBytes: combined,
      truncated,
      ttfbMs: finalTtfbMs,
      totalMs: Math.round(performance.now() - overallStart),
    };
  }

  throw new SsrfBlockedError("redirect_error", "Unexpected end of redirect resolution", inputUrl);
}

export interface TlsInspectionResult {
  checked: boolean;
  valid: boolean;
  authorized: boolean;
  authorization_error: string | null;
  protocol: string | null;
  subject_cn: string | null;
  issuer_cn: string | null;
  valid_from: string | null;
  valid_to: string | null;
  days_remaining: number | null;
}

export async function inspectHttpsCertificate(
  safeTargetUrl: string,
  timeoutMs = 5000
): Promise<TlsInspectionResult> {
  const resolution = await assertSafePublicUrl(safeTargetUrl);
  if (resolution.url.protocol !== "https:") {
    return {
      checked: false,
      valid: false,
      authorized: false,
      authorization_error: "not_https",
      protocol: null,
      subject_cn: null,
      issuer_cn: null,
      valid_from: null,
      valid_to: null,
      days_remaining: null,
    };
  }

  const host = resolution.hostname;
  const port = resolution.url.port ? Number.parseInt(resolution.url.port, 10) : 443;
  const proxyEnv = process.env.HTTPS_PROXY || process.env.https_proxy || process.env.HTTP_PROXY || process.env.http_proxy;

  return new Promise<TlsInspectionResult>((resolve) => {
    let settled = false;
    const finish = (val: TlsInspectionResult) => {
      if (!settled) {
        settled = true;
        resolve(val);
      }
    };

    const timer = setTimeout(() => {
      finish({
        checked: true,
        valid: false,
        authorized: false,
        authorization_error: "tls_handshake_timeout",
        protocol: null,
        subject_cn: null,
        issuer_cn: null,
        valid_from: null,
        valid_to: null,
        days_remaining: null,
      });
    }, timeoutMs);

    const upgradeToTls = (rawSocket?: net.Socket) => {
      const tlsSock = tls.connect(
        {
          ...(rawSocket ? { socket: rawSocket } : { host: resolution.resolvedIps[0], port }),
          servername: net.isIP(host) === 0 ? host : undefined,
          rejectUnauthorized: false,
          ALPNProtocols: ["h2", "http/1.1"],
        },
        () => {
          clearTimeout(timer);
          const cert = tlsSock.getPeerCertificate();
          const authorized = tlsSock.authorized;
          const authErr = tlsSock.authorizationError ? String(tlsSock.authorizationError) : null;
          const validFrom = cert?.valid_from || null;
          const validTo = cert?.valid_to || null;
          let daysRemaining: number | null = null;
          let timeValid = false;
          if (validTo) {
            const expMs = Date.parse(validTo);
            if (!Number.isNaN(expMs)) {
              daysRemaining = Math.floor((expMs - Date.now()) / 86_400_000);
              timeValid = expMs > Date.now();
            }
          }
          const subjectCn =
            typeof cert?.subject?.CN === "string"
              ? cert.subject.CN
              : Array.isArray(cert?.subject?.CN)
              ? cert.subject.CN[0]
              : null;
          const issuerCn =
            typeof cert?.issuer?.CN === "string"
              ? cert.issuer.CN
              : Array.isArray(cert?.issuer?.CN)
              ? cert.issuer.CN[0]
              : typeof cert?.issuer?.O === "string"
              ? cert.issuer.O
              : null;

          tlsSock.end();
          finish({
            checked: true,
            valid: Boolean(authorized && timeValid),
            authorized: Boolean(authorized),
            authorization_error: authErr,
            protocol: tlsSock.getProtocol() || null,
            subject_cn: subjectCn,
            issuer_cn: issuerCn,
            valid_from: validFrom,
            valid_to: validTo,
            days_remaining: daysRemaining,
          });
        }
      );

      tlsSock.on("error", (err) => {
        clearTimeout(timer);
        tlsSock.destroy();
        finish({
          checked: true,
          valid: false,
          authorized: false,
          authorization_error: err.message,
          protocol: null,
          subject_cn: null,
          issuer_cn: null,
          valid_from: null,
          valid_to: null,
          days_remaining: null,
        });
      });
    };

    if (proxyEnv) {
      try {
        const pUrl = new URL(proxyEnv);
        const req = http.request({
          host: pUrl.hostname,
          port: pUrl.port ? Number.parseInt(pUrl.port, 10) : 80,
          method: "CONNECT",
          path: `${host}:${port}`,
          timeout: timeoutMs,
        });
        req.on("connect", (res, socket) => {
          if (res.statusCode === 200) {
            upgradeToTls(socket);
          } else {
            socket.destroy();
            upgradeToTls();
          }
        });
        req.on("error", () => {
          upgradeToTls();
        });
        req.end();
        return;
      } catch {
        // fall through to direct
      }
    }

    upgradeToTls();
  });
}
