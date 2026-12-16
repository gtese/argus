(function runFirefoxBackground() {
  "use strict";
  const core = globalThis.ArgusBrowserCore;
  const bridge = new core.NativeBridge({
    runtime: browser.runtime,
    hostName: "local.argus.bridge"
  });
  const controller = core.createController({
    api: browser,
    browserName: "firefox",
    bridge
  });
  bridge.start();
  controller.start();
})();
