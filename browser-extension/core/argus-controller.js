(function attachArgusController(root, factory) {
  const dependencies = {
    NavigationTracker: null,
    ...(root.ArgusBrowserCore || {})
  };
  const api = factory(dependencies);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.ArgusBrowserCore = Object.assign(root.ArgusBrowserCore || {}, api);
})(typeof globalThis !== "undefined" ? globalThis : this, function createControllerApi(core) {
  "use strict";

  function createController(options) {
    const api = options.api;
    const bridge = options.bridge;
    const browserName = options.browserName || "unknown";
    if (!api || !api.webNavigation || !api.tabs || !bridge) {
      throw new TypeError("browser API, tabs/webNavigation, and bridge are required");
    }
    if (!core.NavigationTracker) throw new Error("NavigationTracker is not loaded");
    const tracker = new core.NavigationTracker({ now: options.now });
    let started = false;

    function emit(details, navigationType, title) {
      const message = tracker.observe(details, { browser: browserName, navigationType, title });
      if (message) bridge.send(message);
    }

    async function emitActiveTab(activeInfo) {
      try {
        const query = { active: true, windowId: activeInfo.windowId };
        const tabs = await api.tabs.query(query);
        const tab = tabs && tabs[0];
        if (!tab) return;
        emit({
          url: tab.url,
          title: tab.title || "",
          tabId: tab.id,
          windowId: tab.windowId,
          frameId: 0
        }, "active_tab");
      } catch {
        // A closing tab or unavailable browser API should not stop the listener.
      }
    }

    function start() {
      if (started) return;
      started = true;
      api.webNavigation.onCommitted.addListener((details) => emit(details, "committed"));
      api.webNavigation.onHistoryStateUpdated.addListener((details) => emit(details, "history_state"));
      api.tabs.onActivated.addListener((activeInfo) => {
        void emitActiveTab(activeInfo);
      });
    }

    return { start, tracker };
  }

  return { createController };
});
