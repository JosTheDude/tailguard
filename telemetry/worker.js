// Counts Tailguard's usage statistics. Stores the report and nothing about who sent it: no address, country or headers.
const TOOLS = ["openvpn", "special", "tailscale", "warp", "wireguard"]; // the raw values in the app

/** Returns the report, or null unless it is exactly what the app sends. */
export function parse(text) {
  let r;
  try { r = JSON.parse(text); } catch { return null; }
  if (!r || typeof r !== "object" || Object.keys(r).sort().join() !== "macOS,tools,version") return null;
  if (typeof r.version !== "string" || !/^\d{1,3}\.\d{1,3}\.\d{1,3}(-beta\.\d{1,3})?$/.test(r.version)) return null;
  if (!Number.isInteger(r.macOS) || r.macOS < 14 || r.macOS > 99) return null;
  if (!Array.isArray(r.tools) || r.tools.some((t, i) => !TOOLS.includes(t) || r.tools.indexOf(t) !== i)) return null;
  return r;
}

export default {
  async fetch(request, env) {
    if (request.method !== "POST") return new Response(null, { status: 405 });
    if (!(Number(request.headers.get("Content-Length")) <= 512)) return new Response(null, { status: 413 });
    const report = parse(await request.text());
    if (!report) return new Response(null, { status: 400 });
    env.STATS.writeDataPoint({
      indexes: [report.version],
      blobs: [report.version, [...report.tools].sort().join(",")],
      doubles: [report.macOS],
    });
    return new Response(null, { status: 204 });
  },
};
