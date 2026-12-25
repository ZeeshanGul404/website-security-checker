/**
 * IP address classification used for SSRF protection.
 *
 * The scanner must never connect to private, loopback, link-local or other
 * reserved addresses — otherwise someone could use it to probe internal
 * networks or cloud metadata endpoints (e.g. 169.254.169.254).
 *
 * Pure functions with no dependencies so they can be unit-tested directly.
 */

/** Parse a dotted IPv4 string into 4 octets, or return null if invalid. */
export function parseIpv4(ip: string): number[] | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    // Reject empty parts, leading +/-, hex, and leading zeros ("010" is
    // octal in some parsers, which is a classic SSRF filter bypass).
    if (!/^(0|[1-9]\d*)$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    octets.push(n);
  }
  return octets;
}

export function isIpv4(ip: string): boolean {
  return parseIpv4(ip) !== null;
}

/**
 * True if the IPv4 address is NOT a normal public internet address:
 * private, loopback, link-local, CGNAT, documentation, benchmarking,
 * multicast, reserved, or "this network".
 */
export function isBlockedIpv4(ip: string): boolean {
  const o = parseIpv4(ip);
  if (!o) return true; // unparseable -> treat as blocked (fail closed)
  const [a, b, c] = o;

  if (a === 0) return true; // 0.0.0.0/8 "this network"
  if (a === 10) return true; // 10.0.0.0/8 private
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local (cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT shared space
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 IETF special registry
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 TEST-NET-1 documentation
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a >= 224 && a <= 239) return true; // 224.0.0.0/4 multicast
  if (a >= 240) return true; // 240.0.0.0/4 reserved (incl. 255.255.255.255 broadcast)
  return false;
}

/**
 * Expand an IPv6 address into 8 groups of 16-bit numbers, or return null.
 * Handles "::" compression, zone ids (fe80::1%eth0) and an embedded
 * dotted IPv4 tail (e.g. ::ffff:192.168.0.1).
 */
export function parseIpv6(ip: string): number[] | null {
  let s = ip.trim().toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  const zoneIndex = s.indexOf("%");
  if (zoneIndex !== -1) s = s.slice(0, zoneIndex);
  if (!s.includes(":")) return null;

  // Embedded IPv4 tail, e.g. ::ffff:127.0.0.1 -> convert last 32 bits.
  if (s.includes(".")) {
    const lastColon = s.lastIndexOf(":");
    if (lastColon === -1) return null;
    const v4 = parseIpv4(s.slice(lastColon + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    s = `${s.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleColon = s.indexOf("::");
  let groups: string[];
  if (doubleColon !== -1) {
    if (s.indexOf("::", doubleColon + 2) !== -1) return null; // only one "::"
    const left = s.slice(0, doubleColon);
    const right = s.slice(doubleColon + 2);
    const leftParts = left === "" ? [] : left.split(":");
    const rightParts = right === "" ? [] : right.split(":");
    const missing = 8 - leftParts.length - rightParts.length;
    if (missing < 1) return null;
    groups = [...leftParts, ...Array(missing).fill("0"), ...rightParts];
  } else {
    groups = s.split(":");
    if (groups.length !== 8) return null;
  }

  const nums: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    nums.push(parseInt(g, 16));
  }
  return nums;
}

export function isIpv6(ip: string): boolean {
  return parseIpv6(ip) !== null;
}

export function isIp(ip: string): boolean {
  return isIpv4(ip) || isIpv6(ip);
}

/**
 * True if the IPv6 address is NOT a normal public internet address.
 * IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible forms are judged by
 * their embedded IPv4 address.
 */
export function isBlockedIpv6(ip: string): boolean {
  const g = parseIpv6(ip);
  if (!g) return true; // fail closed

  const isAllZeroExceptLast = g.slice(0, 7).every((n) => n === 0);
  if (isAllZeroExceptLast && g[7] === 0) return true; // :: unspecified
  if (isAllZeroExceptLast && g[7] === 1) return true; // ::1 loopback

  // IPv4-mapped ::ffff:x.x.x.x — judge the embedded IPv4 address.
  if (g.slice(0, 5).every((n) => n === 0) && g[5] === 0xffff) {
    const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
    return isBlockedIpv4(v4);
  }
  // IPv4-compatible ::x.x.x.x (deprecated, but still a bypass vector).
  if (g.slice(0, 6).every((n) => n === 0)) {
    const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
    return isBlockedIpv4(v4);
  }
  // NAT64 well-known prefix 64:ff9b::/96 embeds an IPv4 address too.
  if (g[0] === 0x0064 && g[1] === 0xff9b && g.slice(2, 6).every((n) => n === 0)) {
    const v4 = `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
    return isBlockedIpv4(v4);
  }

  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local (private)
  if ((g[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // 2001:db8::/32 documentation
  if (g[0] === 0x0100 && (g[1] & 0xffc0) === 0) return true; // 100::/64 discard-only (approx.)
  if (g[0] === 0x2001 && g[1] === 0x0002) return true; // 2001:2::/48 benchmarking
  if ((g[0] & 0xe000) !== 0x2000) return true; // outside 2000::/3 global unicast
  return false;
}

/** True if the IP (v4 or v6) must never be connected to by the scanner. */
export function isBlockedIp(ip: string): boolean {
  if (isIpv4(ip)) return isBlockedIpv4(ip);
  if (isIpv6(ip)) return isBlockedIpv6(ip);
  return true; // not an IP at all -> fail closed
}
