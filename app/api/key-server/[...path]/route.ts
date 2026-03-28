/**
 * Reverse proxy to pbcs-key-server. The browser calls same-origin `/api/key-server/*`
 * so requests are not subject to cross-origin or mixed-content blocks.
 *
 * Upstream URL: PBCS_KEY_SERVER_URL (server-only) or NEXT_PUBLIC_KEY_SERVER_URL.
 */

import { NextRequest, NextResponse } from "next/server";

export const runtime = "nodejs";

/** Allowed paths (SSRF guard). Method must match what the Rust server expects. */
const ALLOWED: Record<string, ReadonlySet<string>> = {
  "oprf/evaluate": new Set(["POST"]),
  "kem/give": new Set(["POST"]),
  "kem/take": new Set(["GET", "HEAD"]),
  "kem/reset": new Set(["POST"]),
};

function upstreamOrigin(): string {
  const fromEnv: string | undefined =
    process.env.PBCS_KEY_SERVER_URL?.trim() ||
    process.env.NEXT_PUBLIC_KEY_SERVER_URL?.trim();
  if (fromEnv && fromEnv.length > 0) {
    return fromEnv.replace(/\/+$/, "");
  }
  return "http://127.0.0.1:9000";
}

async function proxyRequest(req: NextRequest, segments: string[]): Promise<NextResponse> {
  if (segments.length === 0) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }

  const pathStr: string = segments.join("/");
  const methods: ReadonlySet<string> | undefined = ALLOWED[pathStr];
  if (!methods || !methods.has(req.method)) {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }

  const url: URL = new URL(req.url);
  const targetUrl: string = `${upstreamOrigin()}/${pathStr}${url.search}`;

  const forwardHeaders: Headers = new Headers();
  const authorization: string | null = req.headers.get("authorization");
  if (authorization) {
    forwardHeaders.set("authorization", authorization);
  }
  const contentType: string | null = req.headers.get("content-type");
  if (contentType) {
    forwardHeaders.set("content-type", contentType);
  }
  const accept: string | null = req.headers.get("accept");
  if (accept) {
    forwardHeaders.set("accept", accept);
  }

  let body: ArrayBuffer | undefined;
  if (req.method !== "GET" && req.method !== "HEAD") {
    body = await req.arrayBuffer();
  }

  let upstream: Response;
  try {
    upstream = await fetch(targetUrl, {
      method: req.method,
      headers: forwardHeaders,
      body:
        body !== undefined && body.byteLength > 0 ? body : undefined,
    });
  } catch (err) {
    const detail: string = err instanceof Error ? err.message : String(err);
    console.error("[key-server proxy] fetch failed:", targetUrl, detail);
    return NextResponse.json(
      {
        error: "Upstream key server unreachable",
        detail,
        upstream: upstreamOrigin(),
      },
      { status: 502 }
    );
  }

  const outHeaders: Headers = new Headers();
  const uct: string | null = upstream.headers.get("content-type");
  if (uct) {
    outHeaders.set("content-type", uct);
  }

  return new NextResponse(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: outHeaders,
  });
}

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> }
): Promise<NextResponse> {
  const { path } = await context.params;
  const segments: string[] = path ?? [];
  return proxyRequest(req, segments);
}

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> }
): Promise<NextResponse> {
  const { path } = await context.params;
  const segments: string[] = path ?? [];
  return proxyRequest(req, segments);
}

export async function HEAD(
  req: NextRequest,
  context: { params: Promise<{ path: string[] }> }
): Promise<NextResponse> {
  const { path } = await context.params;
  const segments: string[] = path ?? [];
  return proxyRequest(req, segments);
}
