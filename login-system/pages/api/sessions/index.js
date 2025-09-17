import { prisma } from "../../../lib/prisma.js";
import jwt from 'jsonwebtoken';

export default async function handler(req, res) {
  try {
    console.log('Sessions API called with method:', req.method);
    
    if (req.method === "GET") {
      return handleGetSessions(req, res);
    } else if (req.method === "DELETE") {
      return handleDeleteAllSessions(req, res);
    } else {
      return res.status(405).json({ error: "Method not allowed" });
    }
  } catch (error) {
    console.error('Sessions API error:', error);
    return res.status(500).json({ error: 'Internal server error', details: error.message });
  }
}

async function verifyToken(req) {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return { success: false, error: 'Access token required' };
    }

    const token = authHeader.substring(7);
    const decoded = jwt.verify(token, process.env.ACCESS_SECRET);
    
    console.log('Decoded JWT:', { sub: decoded.sub, jti: decoded.jti, type: typeof decoded.sub });
    
    // Ensure userId is an integer
    const userId = parseInt(decoded.sub);
    console.log('User ID (parsed):', userId, 'type:', typeof userId);

    // Check if session exists and is valid
    const session = await prisma.session.findFirst({
      where: {
        jti: decoded.jti,
        userId: userId
      }
    });
    
    console.log('Session query result:', session);
    
    // Also check all sessions for this user
    const allUserSessions = await prisma.session.findMany({
      where: { userId: userId }
    });
    console.log('All user sessions:', allUserSessions);

    if (!session) {
      return { success: false, error: 'Session invalid or revoked' };
    }

    return { success: true, decoded: { ...decoded, sub: userId }, session };
  } catch (error) {
    console.error('Token verification failed:', error);
    return { success: false, error: 'Invalid token' };
  }
}

async function handleGetSessions(req, res) {
  try {
    const authResult = await verifyToken(req);
    if (!authResult.success) {
      return res.status(401).json({ error: authResult.error });
    }
    
    const userId = authResult.decoded.sub;

    // Get user's active sessions
    const sessions = await prisma.session.findMany({
      where: {
        userId: userId
      },
      orderBy: {
        createdAt: 'desc'
      },
      select: {
        id: true,
        jti: true,
        ip: true,
        userAgent: true,
        createdAt: true,
        lastSeen: true
      }
    });
    
    console.log('Session query result:', sessions);

    return res.status(200).json({
      sessions: sessions.map(session => ({
        id: session.id,
        userId: userId,
        ip: session.ip,
        userAgent: session.userAgent,
        createdAt: session.createdAt,
        lastSeen: session.lastSeen
      }))
    });

  } catch (error) {
    console.error('Sessions list error:', error);
    return res.status(500).json({ error: 'Internal server error' });
  }
}

async function handleDeleteAllSessions(req, res) {
  try {
    const authResult = await verifyToken(req);
    if (!authResult.success) {
      return res.status(401).json({ error: authResult.error });
    }

    const userId = authResult.decoded.sub;

    // Delete all sessions for the user
    const result = await prisma.session.deleteMany({
      where: {
        userId: userId
      }
    });

    // Create audit log
    await prisma.auditLog.create({
      data: {
        userId,
        action: 'ALL_SESSIONS_REVOKED',
        metadata: JSON.stringify({ count: result.count })
      }
    });

    return res.status(200).json({ success: true });

  } catch (error) {
    console.error('Sessions revocation error:', error);
    return res.status(500).json({ error: 'Internal server error' });
  }
}