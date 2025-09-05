import Redis from "ioredis";
const url = process.env.REDIS_URL || "redis://localhost:6379";
const r = new Redis(url);
try {
  console.log("PING =>", await r.ping());
  await r.set("demo:key", "works", "EX", 10);
  console.log("GET  =>", await r.get("demo:key"));
} finally {
  r.disconnect();
}
