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

    // Revoke all user sessions
    const revokedSessions = await prisma.session.updateMany({
      where: { 
        userId: req.user.id,
        revoked: false
      },
      data: { 
        revoked: true,
        revokedAt: new Date()
      }
    });

    // Revoke all refresh tokens
    const revokedTokens = await prisma.refreshToken.updateMany({
      where: { 
        userId: req.user.id,
        revoked: false
      },
      data: { revoked: true }
    });

    // Log logout all
    logAuth('logout_all', req.user.id, { 
      sessionsRevoked: revokedSessions.count,
      tokensRevoked: revokedTokens.count,
      ip: req.headers['x-forwarded-for']
    });

    // Audit log
    await prisma.auditLog.create({
      data: {
        userId: req.user.id,
        action: 'USER_LOGOUT_ALL',
        metadata: JSON.stringify({ 
          sessionsRevoked: revokedSessions.count,
          tokensRevoked: revokedTokens.count,
          ip: req.headers['x-forwarded-for'],
          userAgent: req.headers['user-agent']
        })
      }
    });

    res.status(200).json({
      message: 'Logged out from all devices successfully',
      sessionsRevoked: revokedSessions.count,
      tokensRevoked: revokedTokens.count
    });

  } catch (error) {
    logError(error, { endpoint: 'logout-all', userId: req.user?.id });
    console.error('Logout all error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}

export default withSecurity(handler);