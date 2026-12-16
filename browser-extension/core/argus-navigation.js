(function attachArgusNavigation(root, factory) {
  const dependencies = {
    sanitizeTitle: (v) => v,
    sanitizeUrl: () => null,
    ...(root.ArgusBrowserCore || {})
  };
  const api = factory(dependencies);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.ArgusBrowserCore = Object.assign(root.ArgusBrowserCore || {}, api);
})(typeof globalThis !== "undefined" ? globalThis : this, function createNavigationApi(core) {
  "use strict";

  const MAX_TRACKED_TABS = 2048;

  class NavigationTracker {
    constructor(options = {}) {
      this.now = options.now || Date.now;
      this.dedupeWindowMs = options.dedupeWindowMs || 2000;
      this.maxTrackedTabs = options.maxTrackedTabs || MAX_TRACKED_TABS;
      this.byTab = new Map();
    }

    observe(details, context = {}) {
      if (!details || typeof details !== "object") return null;
      if (details.frameId !== undefined && details.frameId !== 0) return null;
      if (typeof details.tabId === "number" && details.tabId < 0) return null;
      const safe = core.sanitizeUrl(details.url);
      if (!safe) return null;

      const navigationType = String(context.navigationType || "committed");
      const tabId = Number.isInteger(details.tabId) ? details.tabId : -1;
      const nowMs = this.now();
      const previous = this.byTab.get(tabId);
      if (
        previous &&
        previous.url === safe.url &&
        nowMs - previous.at < this.dedupeWindowMs &&
        (navigationType === "active_tab" ||
          previous.navigationType === navigationType ||
          navigationType === "committed")
      ) {
        return null;
      }

      const message = {
        version: 1,
        type: "navigation",
        kind: "browser.navigation",
        browser: String(context.browser || "unknown"),
        url: safe.url,
        host: safe.host,
        port: safe.port,
        protocol: safe.protocol,
        urlVisibility: safe.urlVisibility,
        urlSource: "browser_extension",
        title: core.sanitizeTitle(details.title || context.title || ""),
        tabId,
        windowId: Number.isInteger(details.windowId) ? details.windowId : -1,
        frameId: 0,
        navigationType,
        transitionType: String(details.transitionType || ""),
        observedAt: new Date(nowMs).toISOString()
      };

      this.byTab.delete(tabId);
      this.byTab.set(tabId, {
        url: safe.url,
        navigationType,
        at: nowMs
      });
      while (this.byTab.size > this.maxTrackedTabs) {
        this.byTab.delete(this.byTab.keys().next().value);
      }
      return message;
    }
  }

  return { NavigationTracker };
});
