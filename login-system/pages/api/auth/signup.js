import { prisma } from "../../../lib/prisma";
import bcrypt from "bcrypt";

const strong = (pwd) => /(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}/.test(pwd);

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).end();
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: "username & password required" });
  if (!strong(password)) return res.status(400).json({ error: "Password too weak" });

  try {
    const existing = await prisma.user.findUnique({ where: { username } });
    if (existing) return res.status(409).json({ error: "username taken" });

    const hash = await bcrypt.hash(password, 12);
    console.log("Creating user with data:", { username, hashedPassword: "***" });
    console.log("Using Prisma client in signup:", prisma.constructor.name);
    const user = await prisma.user.create({
      data: { username, password: hash },
      select: { id: true, username: true, role: true, createdAt: true }
    });
    console.log("Created user:", user);
    
    // Add password to history
    await prisma.passwordHistory.create({
      data: {
        userId: user.id,
        hash: hash
      }
    });
    
    // Verify the user was actually created by querying immediately
    const verifyUser = await prisma.user.findUnique({
      where: { id: user.id },
      select: { id: true, username: true }
    });
    console.log("Verification query result:", verifyUser);

    res.status(201).json({ user });
  } catch (err) {
    console.error("Signup error:", err);
    res.status(500).json({ error: "internal error" });
  }
}