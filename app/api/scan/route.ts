import { NextRequest, NextResponse } from "next/server";
import { scanWebsite, ScanError } from "@/lib/scan";
import { checkRateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function clientIp(request: NextRequest): string {
  const forwarded = request.headers.get("x-forwarded-for");
  if (forwarded) return forwarded.split(",")[0].trim();
  return request.headers.get("x-real-ip") ?? "unknown";
}

export async function POST(request: NextRequest) {
  const { allowed, retryAfterSeconds } = checkRateLimit(clientIp(request));
  if (!allowed) {
    return NextResponse.json(
      {
        error: `Too many scans. Please wait ${retryAfterSeconds} seconds and try again (limit: 10 scans per minute).`,
      },
      { status: 429, headers: { "Retry-After": String(retryAfterSeconds) } },
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { error: "Invalid request. Send JSON like { \"url\": \"https://example.com\" }." },
      { status: 400 },
    );
  }

  const url = (body as { url?: unknown } | null)?.url;
  try {
    const result = await scanWebsite(url);
    return NextResponse.json(result);
  } catch (err) {
    if (err instanceof ScanError) {
      return NextResponse.json({ error: err.message }, { status: err.status });
    }
    return NextResponse.json(
      { error: "Something went wrong while scanning. Please try again." },
      { status: 500 },
    );
  }
}
