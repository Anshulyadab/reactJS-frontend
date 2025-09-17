import { prisma } from "../../../lib/prisma";
import bcrypt from "bcrypt";
import { signAccess, signRefresh, newJti } from "../../../lib/tokens";
import { sendRefreshCookie } from "../../../lib/http";

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).end();
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: "username & password required" });

  try {
    const user = await prisma.user.findUnique({ where: { username } });
    if (!user) return res.status(401).json({ error: "invalid credentials" });

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(401).json({ error: "invalid credentials" });

    const jti = newJti();
    
    // Create session
    await prisma.session.create({
      data: {
        userId: user.id,
        jti,
        ip: req.headers["x-forwarded-for"] || req.connection?.remoteAddress,
        userAgent: req.headers["user-agent"]
      }
    });

    const accessToken = signAccess(user, jti);
    const refreshToken = signRefresh(user, jti);

    // Store refresh token
    await prisma.refreshToken.create({
      data: { token: refreshToken, userId: user.id }
    });

    sendRefreshCookie(res, refreshToken);

    res.json({
      user: { id: user.id, username: user.username, role: user.role },
      accessToken,
      refreshToken
    });
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).json({ error: "internal error" });
  }
}