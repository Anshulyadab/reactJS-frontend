import { prisma } from "../../../../lib/prisma.js";
import { verifyAccess } from "../../../../lib/tokens.js";
import speakeasy from "speakeasy";
import crypto from "crypto";

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).end();

  try {
    // Verify authentication
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).json({ error: "Missing access" });
    }

    const token = authHeader.split(" ")[1];
    const payload = verifyAccess(token);
    if (!payload) {
      return res.status(401).json({ error: "Invalid access token" });
    }

    const userId = payload.sub;
    const { otp } = req.body || {};

    if (!otp) {
      return res.status(400).json({ error: "OTP token required" });
    }

    // Get user and check if 2FA is already enabled
    const user = await prisma.user.findUnique({ where: { id: userId } });
    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    if (!user.twoFASecret) {
      return res.status(400).json({ error: "2FA setup not initiated" });
    }

    // Verify the OTP token first
    const verified = speakeasy.totp.verify({
      secret: user.twoFASecret,
      encoding: "base32",
      token: otp,
      window: 2 // Allow 2 time steps before/after for clock drift
    });

    if (!verified) {
      // Create audit log for failed verification
      await prisma.auditLog.create({
        data: {
          userId,
          action: "2FA_VERIFY_FAILED",
          metadata: "Invalid OTP token provided",
        }
      });

      return res.status(400).json({ error: "Invalid token" });
    }

    // Check if 2FA is already enabled after OTP verification
    if (user.isTwoFAEnabled) {
      return res.status(400).json({ error: "2FA is already enabled" });
    }

    // Generate backup codes
    const backupCodes = [];
    for (let i = 0; i < 10; i++) {
      backupCodes.push(crypto.randomBytes(4).toString("hex").toUpperCase());
    }

    // Enable 2FA and store backup codes
    await prisma.user.update({
      where: { id: userId },
      data: { isTwoFAEnabled: true }
    });

    // Store backup codes in database (hashed)
    const bcrypt = await import("bcrypt");
    for (const code of backupCodes) {
      const hashedCode = await bcrypt.hash(code, 12);
      await prisma.backupCode.create({
        data: {
          userId,
          codeHash: hashedCode,
          used: false
        }
      });
    }

    // Create audit log for successful verification
    await prisma.auditLog.create({
      data: {
        userId,
        action: "2FA_ENABLED",
        metadata: "2FA successfully enabled with backup codes generated",
      }
    });

    res.json({
      success: true,
      message: "2FA has been successfully enabled",
      backupCodes
    });
  } catch (err) {
    console.error("2FA verify error:", err);
    res.status(500).json({ error: "Internal error" });
  }
}