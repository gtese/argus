const test = require("node:test");
const assert = require("node:assert/strict");
require("../core/argus-url.js");
require("../core/argus-navigation.js");
const { createController } = require("../core/argus-controller.js");

function eventApi() {
  const listeners = new Map();
  return {
    webNavigation: {
      onCommitted: { addListener: (fn) => listeners.set("committed", fn) },
      onHistoryStateUpdated: { addListener: (fn) => listeners.set("history", fn) }
    },
    tabs: {
      onActivated: { addListener: (fn) => listeners.set("active", fn) },
      query: async () => [{
        id: 9,
        windowId: 2,
        url: "https://example.com/active?secret=synthetic&page=2",
        title: "Active"
      }]
    },
    emit: (name, arg) => listeners.get(name)(arg)
  };
}

test("controller registers navigation listeners and emits native messages", async () => {
  const api = eventApi();
  const sent = [];
  const controller = createController({
    api,
    browserName: "firefox",
    bridge: { send: (message) => sent.push(message) },
    now: () => 1_800_000_000_000
  });
  controller.start();
  api.emit("committed", {
    url: "https://example.com/page?token=secret&view=1",
    title: "Page",
    tabId: 1,
    windowId: 2,
    frameId: 0
  });
  api.emit("active", { tabId: 9, windowId: 2 });
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(sent.length, 2);
  assert.equal(sent[0].navigationType, "committed");
  assert.equal(sent[1].navigationType, "active_tab");
  assert.match(sent[1].url, /page=2/);
  assert.ok(!sent[1].url.includes("synthetic"));
});
