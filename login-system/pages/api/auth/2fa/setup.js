import { prisma } from "../../../../lib/prisma.js";
import { verifyAccess } from "../../../../lib/tokens.js";
import speakeasy from "speakeasy";
import QRCode from "qrcode";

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

    // Check if user exists and 2FA is not already enabled
    const user = await prisma.user.findUnique({ where: { id: userId } });
    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    if (user.isTwoFAEnabled) {
      return res.status(400).json({ error: "2FA is already enabled" });
    }

    // Generate secret
    const secret = speakeasy.generateSecret({
      name: `LoginSystem (${user.username})`,
      issuer: "LoginSystem",
      length: 32
    });

    // Generate QR code
    const qrCodeUrl = await QRCode.toDataURL(secret.otpauth_url);

    // Store the secret in database (temporarily until verification)
    await prisma.user.update({
      where: { id: userId },
      data: { twoFASecret: secret.base32 }
    });

    // Create audit log
    await prisma.auditLog.create({
      data: {
        userId,
        action: "2FA_SETUP_INITIATED",
        metadata: "User initiated 2FA setup",
      }
    });

    res.json({
      otpauth_url: secret.otpauth_url,
      base32: secret.base32,
      qrCode: qrCodeUrl
    });
  } catch (err) {
    console.error("2FA setup error:", err);
    res.status(500).json({ error: "Internal error" });
  }
}