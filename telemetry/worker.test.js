import { expect, test } from "bun:test";
import worker, { parse } from "./worker.js";

const good = { version: "0.5.0-beta.1", macOS: 26, tools: ["wireguard", "tailscale"] };

test("accepts only what the app sends", () => {
  expect(parse(JSON.stringify(good))).toEqual(good);
  expect(parse(JSON.stringify({ ...good, tools: [] }))).not.toBeNull();
  for (const bad of [null, [], { ...good, id: "x" }, { ...good, version: "x" }, { ...good, version: 1 }, { ...good, macOS: "26" }, { ...good, macOS: 1 },
    { ...good, tools: ["other"] }, { ...good, tools: ["warp", "warp"] }, { ...good, tools: "warp" }, { version: "0.5.0", macOS: 26 }])
    expect(parse(JSON.stringify(bad))).toBeNull();
  expect(parse("{")).toBeNull();
});

test("stores the report and nothing else", async () => {
  const points = [];
  const env = { STATS: { writeDataPoint: (p) => points.push(p) } };
  const post = (body) => worker.fetch(new Request("https://stats.example/", {
    method: "POST", body, headers: { "Content-Length": String(body.length), "CF-Connecting-IP": "203.0.113.9", "User-Agent": "secret" },
  }), env);
  expect((await post(JSON.stringify(good))).status).toBe(204);
  expect(points).toEqual([{ indexes: ["0.5.0-beta.1"], blobs: ["0.5.0-beta.1", "tailscale,wireguard"], doubles: [26] }]);
  expect((await post("{}")).status).toBe(400);
  expect((await post("x".repeat(600))).status).toBe(413);
  expect((await worker.fetch(new Request("https://stats.example/"), env)).status).toBe(405);
  expect(points.length).toBe(1);
});
