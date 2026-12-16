/* global ArgusBrowserCore, chrome */
importScripts(
  "argus-url.js",
  "argus-navigation.js",
  "argus-bridge.js",
  "argus-controller.js"
);

(function runChromiumBackground() {
  "use strict";
  const core = globalThis.ArgusBrowserCore;
  const bridge = new core.NativeBridge({
    runtime: chrome.runtime,
    hostName: "local.argus.bridge"
  });
  const controller = core.createController({
    api: chrome,
    browserName: "chromium",
    bridge
  });
  bridge.start();
  controller.start();
})();
