import express from "express";
import helmet from "helmet";
import cors from "cors";
import compression from "compression";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import morgan from "morgan";
import { attachReqContext } from "./middleware/reqContext.js";
import authRoutes from "./auth/index.js";
import apiRoutes from "./routes.js";

const app = express();

if (process.env.TRUST_PROXY === "1" || process.env.TRUST_PROXY === "true") {
  app.set("trust proxy", 1);
}

app.use(
  helmet({
    contentSecurityPolicy: process.env.HELMET_CSP_ENABLED === "1" ? undefined : false,
    crossOriginResourcePolicy: { policy: "cross-origin" },
  })
);

const parseOrigins = (v) =>
  (v || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

app.use(
  cors({
    origin: parseOrigins(process.env.CORS_ORIGIN || "http://localhost:5173"),
    credentials: true,
  })
);

app.use(compression());
app.use(cookieParser());
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true, limit: "2mb" }));
app.use(morgan(process.env.NODE_ENV === "production" ? "combined" : "dev"));

app.use(attachReqContext);

const rlEnabled = process.env.RATE_LIMIT_ENABLED === "1";
const mkLimiter = (winMs, max) =>
  rateLimit({
    windowMs: Number(winMs || 60000),
    max: Number(max || 120),
    standardHeaders: true,
    legacyHeaders: false,
  });

if (rlEnabled) {
  app.use(mkLimiter(process.env.RATE_LIMIT_WINDOW_MS, process.env.RATE_LIMIT_MAX));
  app.use(
    "/auth/login",
    mkLimiter(process.env.LOGIN_RATE_LIMIT_WINDOW_MS, process.env.LOGIN_RATE_LIMIT_MAX)
  );
  app.use(
    "/auth/refresh",
    mkLimiter(process.env.REFRESH_RATE_LIMIT_WINDOW_MS, process.env.REFRESH_RATE_LIMIT_MAX)
  );
  app.use(
    "/auth",
    mkLimiter(process.env.AUTH_RATE_LIMIT_WINDOW_MS, process.env.AUTH_RATE_LIMIT_MAX)
  );
}

app.get("/_ping", (_req, res) => res.json({ ok: true }));

app.use("/auth", authRoutes);
app.use("/api", apiRoutes);

app.use((req, res) => {
  res.status(404).json({ message: "Not Found", path: req.path });
});

app.use((err, _req, res, _next) => {
  const status = err.status || err.statusCode || 500;
  res.status(status).json({ message: err.message || "Internal Server Error" });
});

export default app;
