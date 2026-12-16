const test = require("node:test");
const assert = require("node:assert/strict");
const { NativeBridge } = require("../core/argus-bridge.js");

class FakePort {
  constructor(delivered) {
    this.delivered = delivered;
    this.connected = true;
    this.disconnectListeners = [];
    this.messageListeners = [];
    this.onDisconnect = { addListener: (fn) => this.disconnectListeners.push(fn) };
    this.onMessage = { addListener: (fn) => this.messageListeners.push(fn) };
  }
  postMessage(message) {
    if (!this.connected) throw new Error("closed");
    this.delivered.push(message);
  }
  disconnect() {
    this.connected = false;
  }
}

test("bridge sends immediately and bounds offline queue", () => {
  const delivered = [];
  const timers = [];
  let fail = true;
  const runtime = {
    connectNative() {
      if (fail) throw new Error("host unavailable");
      return new FakePort(delivered);
    }
  };
  const bridge = new NativeBridge({
    runtime,
    maxQueue: 3,
    setTimeoutFn: (fn) => {
      timers.push(fn);
      return timers.length;
    },
    clearTimeoutFn() {}
  });
  for (let i = 0; i < 6; i++) bridge.send({ sequence: i });
  assert.equal(bridge.queue.length, 3);
  assert.deepEqual(bridge.queue.map((x) => x.sequence), [3, 4, 5]);
  assert.equal(timers.length, 1);
  fail = false;
  timers.shift()();
  assert.deepEqual(delivered.map((x) => x.sequence), [3, 4, 5]);
  assert.equal(bridge.queue.length, 0);
  bridge.stop();
});
