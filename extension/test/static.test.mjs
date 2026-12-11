// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert";
import { readFileSync, readdirSync } from "node:fs";

const files = readdirSync("build").filter((f) => f.endsWith(".js") || f.endsWith(".html"));

test("no innerHTML, eval or remote scripts", () => {
  for (const f of files) {
    const s = readFileSync("build/" + f, "utf8");
    assert.ok(!/innerHTML|outerHTML|eval\(|new Function|<script[^>]*src="http/.test(s), f);
  }
});

test("generic build has an empty server", () => {
  assert.deepStrictEqual(JSON.parse(readFileSync("build/config.json", "utf8")), { server: "" });
});

test("manifest CSP has no unsafe directives", () => {
  const m = JSON.parse(readFileSync("build/manifest.json", "utf8"));
  assert.strictEqual(m.manifest_version, 3);
  assert.ok(!/unsafe/.test(m.content_security_policy.extension_pages));
});
