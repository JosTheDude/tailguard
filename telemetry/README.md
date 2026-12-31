# Usage statistics

A Cloudflare Worker that counts the reports Tailguard sends at most once a day: its version, the major version of macOS and which tools are turned on in the app. It stores nothing else. Reports have no ID, so they can be counted but not linked. Cloudflare itself sees the sender's address while it handles a request, as any web server does. Analytics Engine keeps data for three months.

```sh
bun test
bunx wrangler deploy
```

Then put the Worker's address in `TailguardStatsURL` in `Resources/Info.plist`. While that is empty the app sends nothing. Anyone can send a well-formed report, so treat the numbers as estimates.

## Queries

Send these to the [SQL API](https://developers.cloudflare.com/analytics/analytics-engine/sql-api/). `blob1` is the version, `blob2` the tools and `double1` the macOS version.

```sql
-- Macs per day
SELECT toStartOfInterval(timestamp, INTERVAL '1' DAY) AS day, sum(_sample_interval) AS macs
FROM tailguard_stats GROUP BY day ORDER BY day

-- Combinations of tools in the last week
SELECT blob2 AS tools, sum(_sample_interval) AS reports
FROM tailguard_stats WHERE timestamp > now() - INTERVAL '7' DAY GROUP BY tools ORDER BY reports DESC
```
