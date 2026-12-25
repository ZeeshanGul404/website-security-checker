/**
 * Very small in-memory rate limiter: max 10 scans per minute per IP.
 *
 * Limitation: on serverless platforms (Vercel) each function instance has
 * its own memory, so this is a speed bump against casual abuse, not a hard
 * guarantee. For production, use a shared store (e.g. Upstash Redis).
 */

const WINDOW_MS = 60_000;
const MAX_REQUESTS = 10;

const buckets = new Map<string, number[]>();

export function checkRateLimit(ip: string): { allowed: boolean; retryAfterSeconds: number } {
  const now = Date.now();
  const recent = (buckets.get(ip) ?? []).filter((t) => now - t < WINDOW_MS);
  if (recent.length >= MAX_REQUESTS) {
    const retryAfterSeconds = Math.max(1, Math.ceil((WINDOW_MS - (now - recent[0])) / 1000));
    buckets.set(ip, recent);
    return { allowed: false, retryAfterSeconds };
  }
  recent.push(now);
  buckets.set(ip, recent);

  // Occasional cleanup so the map doesn't grow forever.
  if (buckets.size > 5000) {
    for (const [key, times] of buckets) {
      if (times.every((t) => now - t >= WINDOW_MS)) buckets.delete(key);
    }
  }
  return { allowed: true, retryAfterSeconds: 0 };
}
