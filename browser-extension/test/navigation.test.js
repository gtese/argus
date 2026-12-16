const test = require("node:test");
const assert = require("node:assert/strict");
require("../core/argus-url.js");
const { NavigationTracker } = require("../core/argus-navigation.js");

test("tracker emits main-frame navigation and filters unsupported traffic", () => {
  let now = 1_800_000_000_000;
  const tracker = new NavigationTracker({ now: () => now });
  const details = {
    url: "https://example.com/path?token=synthetic&view=detail",
    title: "Example",
    tabId: 7,
    windowId: 3,
    frameId: 0
  };
  const event = tracker.observe(details, { browser: "firefox", navigationType: "committed" });
  assert.equal(event.kind, "browser.navigation");
  assert.equal(event.type, "navigation");
  assert.equal(event.browser, "firefox");
  assert.equal(event.tabId, 7);
  assert.equal(event.windowId, 3);
  assert.equal(event.urlSource, "browser_extension");
  assert.match(event.url, /view=detail/);
  assert.ok(!event.url.includes("synthetic"));
  assert.equal(tracker.observe({ ...details, frameId: 2 }, { browser: "firefox" }), null);
  assert.equal(tracker.observe({ ...details, url: "about:blank" }, { browser: "firefox" }), null);
});

test("tracker deduplicates active-tab echo and emits history-state changes", () => {
  let now = 1_800_000_000_000;
  const tracker = new NavigationTracker({ now: () => now });
  const details = { url: "https://example.com/app", tabId: 4, windowId: 1, frameId: 0 };
  assert.ok(tracker.observe(details, { browser: "firefox", navigationType: "committed" }));
  now += 500;
  assert.equal(tracker.observe(details, { browser: "firefox", navigationType: "active_tab" }), null);
  now += 2500;
  assert.ok(tracker.observe(details, { browser: "firefox", navigationType: "active_tab" }));
  const history = tracker.observe({ ...details, url: "https://example.com/app/next" }, {
    browser: "firefox",
    navigationType: "history_state"
  });
  assert.ok(history);
  assert.equal(history.navigationType, "history_state");
});
