import rateLimit from "express-rate-limit";
import Cors from "cors";

// Use per-route: await runMiddleware(req,res,cors)
export const cors = Cors({ 
  origin: process.env.CORS_ORIGIN?.split(",") || [], 
  credentials: true, 
  methods: ["GET","POST","PUT","DELETE"] 
});

export function limiter(windowMs = 60_000, max = 10) {
  return rateLimit({ 
    windowMs, 
    max, 
    standardHeaders: true, 
    legacyHeaders: false 
  });
}

export const runMiddleware = (req, res, fn) =>
  new Promise((resolve, reject) => 
    fn(req, res, (result) => 
      (result instanceof Error ? reject(result) : resolve(result))
    )
  );