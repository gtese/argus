(function attachArgusBridge(root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.ArgusBrowserCore = Object.assign(root.ArgusBrowserCore || {}, api);
})(typeof globalThis !== "undefined" ? globalThis : this, function createBridgeApi() {
  "use strict";

  class NativeBridge {
    constructor(options = {}) {
      if (!options.runtime || typeof options.runtime.connectNative !== "function") {
        throw new TypeError("runtime.connectNative is required");
      }
      this.runtime = options.runtime;
      this.hostName = options.hostName || "local.argus.bridge";
      this.maxQueue = options.maxQueue || 256;
      this.reconnectMinMs = options.reconnectMinMs || 5000;
      this.reconnectMaxMs = options.reconnectMaxMs || 300000;
      this.setTimeoutFn = options.setTimeoutFn || setTimeout;
      this.clearTimeoutFn = options.clearTimeoutFn || clearTimeout;
      this.queue = [];
      this.port = null;
      this.reconnectMs = this.reconnectMinMs;
      this.timer = null;
      this.stopped = false;
    }

    start() {
      this.stopped = false;
      this.connect();
    }

    stop() {
      this.stopped = true;
      if (this.timer !== null) this.clearTimeoutFn(this.timer);
      this.timer = null;
      if (this.port && typeof this.port.disconnect === "function") {
        try {
          this.port.disconnect();
        } catch {
          // The browser may already have closed the port.
        }
      }
      this.port = null;
    }

    enqueue(message) {
      if (!message || typeof message !== "object") return;
      if (this.queue.length >= this.maxQueue) this.queue.shift();
      this.queue.push(message);
    }

    connect() {
      if (this.stopped || this.port) return this.port;
      try {
        const port = this.runtime.connectNative(this.hostName);
        this.port = port;
        this.reconnectMs = this.reconnectMinMs;
        if (port.onMessage && typeof port.onMessage.addListener === "function") {
          port.onMessage.addListener(() => {});
        }
        if (port.onDisconnect && typeof port.onDisconnect.addListener === "function") {
          port.onDisconnect.addListener(() => {
            this.port = null;
            this.scheduleReconnect();
          });
        }
        this.flush();
      } catch {
        this.port = null;
        this.scheduleReconnect();
      }
      return this.port;
    }

    scheduleReconnect() {
      if (this.stopped || this.timer !== null) return;
      const delay = this.reconnectMs;
      this.reconnectMs = Math.min(this.reconnectMaxMs, this.reconnectMs * 2);
      this.timer = this.setTimeoutFn(() => {
        this.timer = null;
        this.connect();
      }, delay);
    }

    send(message) {
      this.enqueue(message);
      if (!this.port) this.connect();
      else this.flush();
    }

    flush() {
      if (!this.port) return;
      while (this.queue.length > 0) {
        try {
          this.port.postMessage(this.queue[0]);
          this.queue.shift();
        } catch {
          this.port = null;
          this.scheduleReconnect();
          return;
        }
      }
    }
  }

  return { NativeBridge };
});
