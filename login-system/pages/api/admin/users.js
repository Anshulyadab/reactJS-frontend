import prisma from "../../../lib/prisma.js";
import jwt from "jsonwebtoken";

export default async function handler(req, res) {
  if (req.method !== "GET") {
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

    // Get all users (excluding sensitive data)
    const users = await prisma.user.findMany({
      select: {
        id: true,
        username: true,
        role: true,
        createdAt: true,
        isTwoFAEnabled: true
      },
      orderBy: {
        createdAt: "desc"
      }
    });

    // Create audit log
    await prisma.auditLog.create({
      data: {
        userId: decoded.sub,
        action: "LIST_USERS",
        metadata: JSON.stringify({
          userCount: users.length
        })
      }
    });

    return res.status(200).json({ users });

  } catch (error) {
    console.error("Admin users list error:", error);
    return res.status(500).json({ error: "Internal server error" });
  }
}