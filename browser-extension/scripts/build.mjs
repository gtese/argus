import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const output = resolve(root, "dist");
const coreFiles = [
  "argus-url.js",
  "argus-navigation.js",
  "argus-bridge.js",
  "argus-controller.js"
];

rmSync(output, { recursive: true, force: true });
mkdirSync(output, { recursive: true });

function buildTarget(name, sourceDirectory, backgroundFile, archiveName) {
  const target = join(output, name);
  mkdirSync(target, { recursive: true });
  for (const file of coreFiles) {
    cpSync(join(root, "core", file), join(target, file));
  }
  cpSync(join(root, sourceDirectory, "manifest.json"), join(target, "manifest.json"));
  cpSync(join(root, sourceDirectory, backgroundFile), join(target, "background.js"));
  const manifest = JSON.parse(readFileSync(join(target, "manifest.json"), "utf8"));
  writeFileSync(join(target, "BUILD_INFO.json"), JSON.stringify({
    name: manifest.name,
    version: manifest.version,
    manifestVersion: manifest.manifest_version
  }, null, 2) + "\n");
  const archive = join(output, archiveName);
  execFileSync("zip", ["-q", "-r", archive, "."], { cwd: target });
  return archive;
}

const firefox = buildTarget("firefox", "firefox", "background.js", "argus-browser-firefox.xpi");
const chromium = buildTarget("chromium", "chromium", "background.js", "argus-browser-chromium.zip");
console.log(JSON.stringify({ firefox, chromium }, null, 2));
