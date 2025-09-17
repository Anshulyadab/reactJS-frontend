import { prisma } from "../../../../lib/prisma.js";
import { verifyAccess } from "../../../../lib/tokens.js";

export default async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    // Extract token from Authorization header
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).json({ error: "Access token required" });
    }

    const token = authHeader.split(" ")[1];
    const decoded = verifyAccess(token);
    
    if (!decoded) {
      return res.status(401).json({ error: "Invalid access token" });
    }

    const user = await prisma.user.findUnique({
      where: { id: decoded.sub },
      select: {
        id: true,
        username: true,
        role: true,
        profile: {
          select: {
            name: true,
            bio: true,
            phone: true,
          }
        }
      }
    });

    if (!user) {
      return res.status(404).json({ error: "User not found" });
    }

    return res.status(200).json(user);

  } catch (error) {
    console.error("Profile fetch error:", error);
    return res.status(500).json({ error: "Internal server error" });
  }
}