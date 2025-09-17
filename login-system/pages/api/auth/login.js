import { prisma } from "../../../lib/prisma";
import bcrypt from "bcrypt";
import { signAccess, signRefresh, newJti } from "../../../lib/tokens";
import { sendRefreshCookie } from "../../../lib/http";
import speakeasy from "speakeasy";
import { incrementLoginSuccess, incrementLoginFailure } from "../metrics";

// Rate limiting store (in production, use Redis or similar)
const loginAttempts = new Map();

export default async function handler(req, res) {
  // Add security headers
  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("X-XSS-Protection", "1; mode=block");

  if (req.method !== "POST") return res.status(405).end();
  const { username, password, otp } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: "username & password required" });

  // Rate limiting check
  const clientIp = req.headers["x-forwarded-for"] || req.connection?.remoteAddress || "unknown";
  const attemptKey = `${clientIp}:${username}`;
  const attempts = loginAttempts.get(attemptKey) || { count: 0, lastAttempt: 0 };
  
  // Reset attempts after 15 minutes
  if (Date.now() - attempts.lastAttempt > 15 * 60 * 1000) {
    attempts.count = 0;
  }
  
  if (attempts.count >= 5) {
    return res.status(429).json({ error: "Too many requests" });
  }

  try {
    const user = await prisma.user.findUnique({ where: { username } });
    if (!user) {
      // Increment failed attempts
      attempts.count++;
      attempts.lastAttempt = Date.now();
      loginAttempts.set(attemptKey, attempts);
      incrementLoginFailure(); // Track failed login metric
      return res.status(401).json({ error: "invalid credentials" });
    }

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) {
      // Increment failed attempts
      attempts.count++;
      attempts.lastAttempt = Date.now();
      loginAttempts.set(attemptKey, attempts);
      incrementLoginFailure(); // Track failed login metric
      return res.status(401).json({ error: "invalid credentials" });
    }

    // Check if 2FA is enabled for this user
    if (user.isTwoFAEnabled) {
      if (!otp) {
        return res.status(401).json({ error: "2FA required/invalid" });
      }

      // Verify OTP token
      const verified = speakeasy.totp.verify({
        secret: user.twoFASecret,
        encoding: "base32",
        token: otp,
        window: 2
      });

      if (!verified) {
        // Check if it's a backup code
        const backupCodes = await prisma.backupCode.findMany({
          where: { userId: user.id, used: false }
        });

        let backupCodeValid = false;
        for (const backupCode of backupCodes) {
          const isValid = await bcrypt.compare(otp, backupCode.codeHash);
          if (isValid) {
            // Mark backup code as used
            await prisma.backupCode.update({
              where: { id: backupCode.id },
              data: { used: true }
            });
            backupCodeValid = true;
            break;
          }
        }

        if (!backupCodeValid) {
          // Increment failed attempts for invalid 2FA
          attempts.count++;
          attempts.lastAttempt = Date.now();
          loginAttempts.set(attemptKey, attempts);
          incrementLoginFailure(); // Track failed login metric
          return res.status(401).json({ error: "2FA required/invalid" });
        }
      }
    }

    // Reset attempts on successful login
    loginAttempts.delete(attemptKey);
    incrementLoginSuccess(); // Track successful login metric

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
      access: accessToken,
      refresh: refreshToken
    });
  } catch (err) {
    console.error("Login error:", err);
    res.status(500).json({ error: "internal error" });
  }
}