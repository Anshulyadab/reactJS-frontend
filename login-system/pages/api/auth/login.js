import { prisma } from "../../../lib/prisma";
import bcrypt from "bcrypt";
import { signAccess, signRefresh, newJti } from "../../../lib/tokens";
import { sendRefreshCookie } from "../../../lib/http";
import speakeasy from "speakeasy";

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).end();
  const { username, password, otp } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: "username & password required" });

  try {
    const user = await prisma.user.findUnique({ where: { username } });
    if (!user) return res.status(401).json({ error: "invalid credentials" });

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(401).json({ error: "invalid credentials" });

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
          return res.status(401).json({ error: "2FA required/invalid" });
        }
      }
    }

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