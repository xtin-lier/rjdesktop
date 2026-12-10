import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ADMIN_ROOT = path.resolve(__dirname, "..");

async function loadFormatters() {
  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "rj-admin-fmt-"));
  const outFile = path.join(outDir, "formatters.mjs");
  await esbuild.build({
    entryPoints: [path.join(ADMIN_ROOT, "src/utils/formatters.ts")],
    bundle: true,
    format: "esm",
    platform: "node",
    outfile: outFile,
  });
  return import(`${outFile}?t=${Date.now()}`);
}

test("P2-156: compatible CLI filtering respects allowed_clis, OS sandbox, and ops restriction", async () => {
  const fmt = await loadFormatters();
  assert.deepEqual(
    fmt.getCompatibleClisForRole({ allowed_clis: ["codex"], requires_os_sandbox: true }, "ops", "codex"),
    ["codex"]
  );
  assert.deepEqual(
    fmt.getCompatibleClisForRole({ allowed_clis: ["hermes", "opencode", "codex"], requires_os_sandbox: false }, "ops", "opencode"),
    ["opencode", "codex"]
  );
  assert.deepEqual(
    fmt.getCompatibleClisForRole({ allowed_clis: ["opencode", "codex"], requires_os_sandbox: false }, "dev", "opencode"),
    ["opencode", "codex"]
  );
});

test("P2-156: formatAdminError translates incompatible_cli and protocol_incompatible into Chinese without English details", async () => {
  const fmt = await loadFormatters();
  const errCli = fmt.formatAdminError("incompatible_cli: requires_os_sandbox only allows codex (06 §6.3)");
  assert.match(errCli, /不兼容/);
  assert.ok(!errCli.includes("incompatible_cli"));
  assert.ok(!errCli.includes("requires_os_sandbox"));
  assert.ok(!errCli.includes("06 §"));

  const errProto = fmt.formatAdminError(
    "protocol_incompatible: Codex requires OpenAI Responses API (qwen-max)"
  );
  assert.match(errProto, /接口协议/);
  assert.ok(!errProto.includes("protocol_incompatible"));
  assert.ok(!errProto.includes("qwen-max"));
  assert.ok(!errProto.includes("06 §"));
});

test("P2-157: RESOURCE_CATEGORY_LABELS covers all server categories and hides unknown raw keys", async () => {
  const fmt = await loadFormatters();
  for (const cat of [
    "legacy_chat",
    "audit_log",
    "legacy_artifact",
    "shared_artifact",
    "bookstack_ragflow_history",
  ]) {
    const label = fmt.formatResourceCategoryLabel(cat);
    assert.ok(label && label !== cat && label !== "其他归档数据", `missing label for ${cat}`);
  }
  const unknown = fmt.formatResourceCategoryLabel("some_unknown_category");
  assert.equal(unknown, "其他归档数据");
  assert.ok(!unknown.includes("some_unknown_category"));
});
