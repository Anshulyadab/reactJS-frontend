import { prisma } from "../../../../lib/prisma.js";
import { verifyAccess } from "../../../../lib/tokens.js";

export default async function handler(req, res) {
  if (req.method !== "PUT") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    // Extract token from Authorization header
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).json({ error: "Missing access" });
    }

    const token = authHeader.split(" ")[1];
    const decoded = verifyAccess(token);
    
    if (!decoded) {
      return res.status(401).json({ error: "Invalid access token" });
    }

    const { name, bio, role, ...otherFields } = req.body;

    // Validate allowed fields (ignore disallowed fields like role)
    const allowedFields = {};
    if (name !== undefined) allowedFields.name = name;
    if (bio !== undefined) allowedFields.bio = bio;

    // Get current user to check if profile exists
    const currentUser = await prisma.user.findUnique({
      where: { id: decoded.sub },
      include: { profile: true }
    });

    if (!currentUser) {
      return res.status(404).json({ error: "User not found" });
    }

    let updatedProfile;

    if (currentUser.profile) {
      // Update existing profile
      updatedProfile = await prisma.profile.update({
        where: { userId: decoded.sub },
        data: allowedFields,
        select: {
          name: true,
          phone: true,
          bio: true,
        }
      });
    } else {
      // Create new profile
      updatedProfile = await prisma.profile.create({
        data: {
          userId: decoded.sub,
          ...allowedFields
        },
        select: {
          name: true,
          phone: true,
          bio: true,
        }
      });
    }

    return res.status(200).json({
      success: true,
      profile: updatedProfile
    });

  } catch (error) {
    console.error("Profile update error:", error);
    return res.status(500).json({ error: "Internal server error" });
  }
}