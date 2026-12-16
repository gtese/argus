(function attachArgusUrl(root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.ArgusBrowserCore = Object.assign(root.ArgusBrowserCore || {}, api);
})(typeof globalThis !== "undefined" ? globalThis : this, function createUrlApi() {
  "use strict";

  const MAX_URL_LENGTH = 8192;
  const MAX_TITLE_LENGTH = 256;
  const REDACTED = "[REDACTED]";
  const SENSITIVE_NAMES = [
    "token", "secret", "password", "passwd", "passphrase", "credential",
    "authorization", "auth", "apikey", "accesskey", "privatekey", "signature",
    "session", "jwt", "bearer", "oauth", "cookie", "sig", "code"
  ];

  function isSensitiveQueryName(name) {
    const compact = String(name || "").toLowerCase().replace(/[^a-z0-9]/g, "");
    if (!compact) return false;
    if (SENSITIVE_NAMES.some((part) => compact.includes(part))) return true;
    return compact === "key" || compact.endsWith("key");
  }

  function sanitizeTitle(value) {
    if (typeof value !== "string") return "";
    return value
      .replace(/[\u0000-\u001f\u007f]+/g, " ")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, MAX_TITLE_LENGTH);
  }

  function sanitizeUrl(raw) {
    if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_URL_LENGTH) {
      return null;
    }
    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      return null;
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (!parsed.hostname) return null;

    parsed.username = "";
    parsed.password = "";
    parsed.hash = "";
    parsed.hostname = parsed.hostname.replace(/\.+$/, "").toLowerCase();

    for (const name of Array.from(parsed.searchParams.keys())) {
      if (isSensitiveQueryName(name)) parsed.searchParams.set(name, REDACTED);
    }

    let safeUrl = parsed.toString().replace(/%5BREDACTED%5D/gi, REDACTED);
    if (safeUrl.length > MAX_URL_LENGTH) return null;
    const protocol = parsed.protocol.slice(0, -1);
    const port = parsed.port ? Number(parsed.port) : protocol === "https" ? 443 : 80;
    return {
      url: safeUrl,
      protocol,
      host: parsed.hostname,
      port,
      path: parsed.pathname,
      urlVisibility: "observed",
      urlSource: "browser_extension"
    };
  }

  return {
    MAX_URL_LENGTH,
    MAX_TITLE_LENGTH,
    REDACTED,
    isSensitiveQueryName,
    sanitizeTitle,
    sanitizeUrl
  };
});
