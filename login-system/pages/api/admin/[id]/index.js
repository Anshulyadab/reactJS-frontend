import prisma from "../../../../lib/prisma.js";
import jwt from "jsonwebtoken";

export default async function handler(req, res) {
  if (req.method !== "DELETE") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    // Verify admin access
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Access token required' });
    }

    const token = authHeader.substring(7);
    const decoded = jwt.verify(token, process.env.ACCESS_SECRET);
    
    if (decoded.role !== "admin") {
      return res.status(403).json({ error: "Forbidden" });
    }

    // Get user ID from URL
    const { id: targetUserId } = req.query;
    
    if (!targetUserId) {
      return res.status(400).json({ error: "User ID required" });
    }

    // Check if target user exists
    const targetUser = await prisma.user.findUnique({
      where: { id: parseInt(targetUserId) }
    });

    if (!targetUser) {
      return res.status(404).json({ error: "User not found" });
    }

    // Delete related records first (cascade delete)
    await prisma.refreshToken.deleteMany({
      where: { userId: parseInt(targetUserId) }
    });

    await prisma.session.deleteMany({
      where: { userId: parseInt(targetUserId) }
    });

    await prisma.backupCode.deleteMany({
      where: { userId: parseInt(targetUserId) }
    });

    await prisma.passwordHistory.deleteMany({
      where: { userId: parseInt(targetUserId) }
    });

    await prisma.profile.deleteMany({
      where: { userId: parseInt(targetUserId) }
    });

    // Delete the user
    await prisma.user.delete({
      where: { id: parseInt(targetUserId) }
    });

    // Create audit log
    await prisma.auditLog.create({
      data: {
        userId: decoded.sub,
        action: "DELETE_USER",
        metadata: JSON.stringify({
          targetId: parseInt(targetUserId),
          targetUsername: targetUser.username,
          targetRole: targetUser.role
        })
      }
    });

    return res.status(200).json({ success: true });

  } catch (error) {
    console.error("Admin delete user error:", error);
    return res.status(500).json({ error: "Internal server error" });
  }
}