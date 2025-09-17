import jwt from 'jsonwebtoken';
import prisma from './prisma.js';

export async function verifyAccess(req, res, next) {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Access token required' });
    }

    const token = authHeader.substring(7);
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // Check if session is still valid
    const session = await prisma.session.findUnique({
      where: { jti: decoded.jti },
      include: { user: true }
    });

    if (!session || session.revoked) {
      return res.status(401).json({ error: 'Session invalid or revoked' });
    }

    // Update last seen
    await prisma.session.update({
      where: { id: session.id },
      data: { lastSeen: new Date() }
    });

    req.user = session.user;
    req.session = session;
    
    if (next) next();
    return { user: session.user, session };
  } catch (error) {
    console.error('Token verification failed:', error);
    return res.status(401).json({ error: 'Invalid token' });
  }
}

export function requireRole(role) {
  return async (req, res, next) => {
    const result = await verifyAccess(req, res);
    if (!result) return;

    if (req.user.role !== role && req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }

    if (next) next();
  };
}

export function requireAdmin(req, res, next) {
  return requireRole('admin')(req, res, next);
}