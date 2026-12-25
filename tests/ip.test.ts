import { test } from "node:test";
import assert from "node:assert/strict";
import { isBlockedIp, isIpv4, isIpv6, parseIpv6 } from "../lib/ip.ts";

test("public IPv4 addresses are allowed", () => {
  for (const ip of ["8.8.8.8", "1.1.1.1", "93.184.216.34", "140.82.121.4", "172.32.0.1", "100.63.255.255"]) {
    assert.equal(isBlockedIp(ip), false, ip);
  }
});

test("private / loopback / reserved IPv4 addresses are blocked", () => {
  const blocked = [
    "127.0.0.1", // loopback
    "127.5.0.9",
    "10.0.0.5", // private
    "172.16.0.1", // private
    "172.31.255.255",
    "192.168.1.1", // private
    "169.254.169.254", // link-local cloud metadata
    "100.64.0.1", // CGNAT
    "0.0.0.0",
    "0.1.2.3",
    "192.0.0.1",
    "192.0.2.1", // TEST-NET-1
    "198.51.100.1",
    "203.0.113.1",
    "198.18.0.1", // benchmarking
    "224.0.0.1", // multicast
    "240.0.0.1", // reserved
    "255.255.255.255", // broadcast
  ];
  for (const ip of blocked) {
    assert.equal(isBlockedIp(ip), true, ip);
  }
});

test("invalid IPv4 strings are rejected / fail closed", () => {
  for (const ip of ["999.1.1.1", "1.2.3", "1.2.3.4.5", "010.0.0.1", "a.b.c.d", ""]) {
    assert.equal(isIpv4(ip), false, ip);
    assert.equal(isBlockedIp(ip), true, ip);
  }
});

test("public IPv6 addresses are allowed", () => {
  for (const ip of ["2606:4700:4700::1111", "2001:4860:4860::8888", "2a00:1450:4000::1"]) {
    assert.equal(isIpv6(ip), true, ip);
    assert.equal(isBlockedIp(ip), false, ip);
  }
});

test("private / loopback / link-local IPv6 addresses are blocked", () => {
  const blocked = [
    "::1", // loopback
    "::", // unspecified
    "fe80::1", // link-local
    "fe80::1%eth0", // link-local with zone id
    "fc00::1", // unique local
    "fd12:3456::1",
    "ff02::1", // multicast
    "2001:db8::1", // documentation
  ];
  for (const ip of blocked) {
    assert.equal(isBlockedIp(ip), true, ip);
  }
});

test("IPv4-mapped IPv6 is judged by the embedded IPv4 address", () => {
  assert.equal(isBlockedIp("::ffff:127.0.0.1"), true);
  assert.equal(isBlockedIp("::ffff:169.254.169.254"), true);
  assert.equal(isBlockedIp("::ffff:192.168.0.1"), true);
  assert.equal(isBlockedIp("::ffff:8.8.8.8"), false);
  // Hex form of the mapped address: ::ffff:7f00:1 == 127.0.0.1
  assert.equal(isBlockedIp("::ffff:7f00:1"), true);
  // NAT64 embedding a private address
  assert.equal(isBlockedIp("64:ff9b::a9fe:a9fe"), true); // 169.254.169.254
});

test("parseIpv6 expands compression correctly", () => {
  assert.deepEqual(parseIpv6("::1"), [0, 0, 0, 0, 0, 0, 0, 1]);
  assert.deepEqual(
    parseIpv6("2001:db8::1"),
    [0x2001, 0x0db8, 0, 0, 0, 0, 0, 1],
  );
  assert.equal(parseIpv6("not-an-ip"), null);
  assert.equal(parseIpv6("1::2::3"), null);
});
