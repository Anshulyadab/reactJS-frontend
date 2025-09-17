import jwt from 'jsonwebtoken';
import prisma from '../../../lib/prisma.js';
import { withSecurity } from '../../../lib/security.js';
import { verifyAccess } from '../../../lib/verifyAccess.js';
import { logAuth, logError } from '../../../lib/logger.js';

async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    // Verify access token
    const authResult = await verifyAccess(req, res);
    if (!authResult) return; // Response already sent by verifyAccess

    const { refreshToken } = req.body;

    // Revoke current session
    await prisma.session.update({
      where: { id: req.session.id },
      data: { 
        revoked: true,
        revokedAt: new Date()
      }
    });

    // Revoke refresh token if provided
    if (refreshToken) {
      await prisma.refreshToken.updateMany({
        where: { 
          token: refreshToken,
          userId: req.user.id
        },
        data: { revoked: true }
      });
    }

    // Log logout
    logAuth('logout', req.user.id, { 
      sessionId: req.session.id,
      ip: req.headers['x-forwarded-for']
    });

    // Audit log
    await prisma.auditLog.create({
      data: {
        userId: req.user.id,
        action: 'USER_LOGOUT',
        metadata: JSON.stringify({ 
          sessionId: req.session.id,
          ip: req.headers['x-forwarded-for'],
          userAgent: req.headers['user-agent']
        })
      }
    });

    res.status(200).json({
      message: 'Logged out successfully'
    });

  } catch (error) {
    logError(error, { endpoint: 'logout', userId: req.user?.id });
    console.error('Logout error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}

export default withSecurity(handler);