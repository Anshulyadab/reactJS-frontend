import prisma from "../../../../lib/prisma.js";
import jwt from "jsonwebtoken";

export default async function handler(req, res) {
  if (req.method !== "PUT") {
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

    // Update user role to admin
    const updatedUser = await prisma.user.update({
      where: { id: parseInt(targetUserId) },
      data: { role: "admin" }
    });

    // Create audit log
    await prisma.auditLog.create({
      data: {
        userId: decoded.sub,
        action: "PROMOTE_USER",
        metadata: JSON.stringify({
          targetId: parseInt(targetUserId),
          targetUsername: targetUser.username,
          previousRole: targetUser.role,
          newRole: "admin"
        })
      }
    });

    return res.status(200).json({
      success: true,
      user: {
        id: updatedUser.id,
        username: updatedUser.username,
        role: updatedUser.role
      }
    });

  } catch (error) {
    console.error("Admin promote user error:", error);
    return res.status(500).json({ error: "Internal server error" });
  }
}