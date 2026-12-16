const test = require("node:test");
const assert = require("node:assert/strict");
const { sanitizeUrl, sanitizeTitle, isSensitiveQueryName } = require("../core/argus-url.js");

test("sanitizeUrl keeps path and non-secret query values while redacting secrets", () => {
  const result = sanitizeUrl(
    "https://User:Pass@Example.COM.:8443/a/b?view=summary&token=secret-token&lang=zh#private-fragment"
  );
  assert.equal(result.protocol, "https");
  assert.equal(result.host, "example.com");
  assert.equal(result.port, 8443);
  assert.equal(result.path, "/a/b");
  assert.equal(result.urlVisibility, "observed");
  assert.equal(result.urlSource, "browser_extension");
  const parsed = new URL(result.url);
  assert.equal(parsed.username, "");
  assert.equal(parsed.password, "");
  assert.equal(parsed.hash, "");
  assert.equal(parsed.searchParams.get("view"), "summary");
  assert.equal(parsed.searchParams.get("lang"), "zh");
  assert.equal(parsed.searchParams.get("token"), "[REDACTED]");
  assert.ok(!result.url.includes("secret-token"));
  assert.ok(!result.url.includes("private-fragment"));
});

test("sensitive query detection is case and separator insensitive", () => {
  for (const name of ["access_token", "API-Key", "clientSecret", "PASSWD", "x-amz-signature", "session_id", "oauth_code"]) {
    assert.equal(isSensitiveQueryName(name), true, name);
  }
  for (const name of ["view", "page", "lang", "project_id"]) {
    assert.equal(isSensitiveQueryName(name), false, name);
  }
});

test("only top-level web schemes are accepted", () => {
  assert.equal(sanitizeUrl("chrome://settings"), null);
  assert.equal(sanitizeUrl("about:preferences"), null);
  assert.equal(sanitizeUrl("file:///etc/passwd"), null);
  assert.equal(sanitizeUrl("javascript:alert(1)"), null);
  assert.equal(sanitizeUrl("data:text/plain,secret"), null);
  assert.equal(sanitizeUrl("https://example.com/" + "a".repeat(9000)), null);
});

test("sanitizeTitle strips controls and bounds length", () => {
  const title = sanitizeTitle("  a\u0000b\n c " + "x".repeat(400));
  assert.ok(!title.includes("\u0000"));
  assert.equal(title.length, 256);
});
