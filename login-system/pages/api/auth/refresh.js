import jwt from 'jsonwebtoken';
import { v4 as uuidv4 } from 'uuid';
import prisma from '../../../lib/prisma.js';
import { withSecurity } from '../../../lib/security.js';
import { logAuth, logSecurity, logError } from '../../../lib/logger.js';

async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ error: 'Refresh token required' });
    }

    // Verify refresh token
    let decoded;
    try {
      decoded = jwt.verify(refreshToken, process.env.JWT_REFRESH_SECRET);
    } catch (error) {
      logSecurity('invalid_refresh_token', { 
        token: refreshToken.substring(0, 20) + '...', 
        ip: req.headers['x-forwarded-for'] 
      });
      return res.status(401).json({ error: 'Invalid refresh token' });
    }

    // Find and validate stored refresh token
    const storedToken = await prisma.refreshToken.findUnique({
      where: { token: refreshToken },
      include: { user: true }
    });

    if (!storedToken || storedToken.revoked) {
      logSecurity('revoked_refresh_token_used', { 
        userId: decoded.userId, 
        ip: req.headers['x-forwarded-for'] 
      });
      return res.status(401).json({ error: 'Refresh token revoked or invalid' });
    }

    // Check if session is still valid
    const session = await prisma.session.findUnique({
      where: { jti: decoded.jti }
    });

    if (!session || session.revoked) {
      // Revoke the refresh token as session is invalid
      await prisma.refreshToken.update({
        where: { id: storedToken.id },
        data: { revoked: true }
      });
      
      return res.status(401).json({ error: 'Session invalid or revoked' });
    }

    // REFRESH ROTATION: Revoke old refresh token
    await prisma.refreshToken.update({
      where: { id: storedToken.id },
      data: { revoked: true }
    });

    // Create new session JTI for token rotation
    const newJti = uuidv4();
    
    // Update session with new JTI
    await prisma.session.update({
      where: { id: session.id },
      data: { 
        jti: newJti,
        lastSeen: new Date(),
        ip: req.headers['x-forwarded-for'] || session.ip,
        userAgent: req.headers['user-agent'] || session.userAgent
      }
    });

    // Generate new tokens
    const newAccessToken = jwt.sign(
      { 
        userId: storedToken.user.id, 
        username: storedToken.user.username, 
        role: storedToken.user.role, 
        jti: newJti 
      },
      process.env.JWT_SECRET,
      { expiresIn: '15m' }
    );

    const newRefreshToken = jwt.sign(
      { userId: storedToken.user.id, jti: newJti },
      process.env.JWT_REFRESH_SECRET,
      { expiresIn: '7d' }
    );

    // Store new refresh token
    await prisma.refreshToken.create({
      data: {
        token: newRefreshToken,
        userId: storedToken.user.id
      }
    });

    // Log token refresh
    logAuth('token_refresh', storedToken.user.id, { 
      sessionId: session.id,
      ip: req.headers['x-forwarded-for']
    });

    // Audit log
    await prisma.auditLog.create({
      data: {
        userId: storedToken.user.id,
        action: 'TOKEN_REFRESH',
        metadata: JSON.stringify({ 
          sessionId: session.id,
          ip: req.headers['x-forwarded-for'],
          oldJti: decoded.jti,
          newJti
        })
      }
    });

    res.status(200).json({
      message: 'Tokens refreshed successfully',
      accessToken: newAccessToken,
      refreshToken: newRefreshToken
    });

  } catch (error) {
    logError(error, { endpoint: 'refresh', body: req.body });
    console.error('Refresh error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}

export default withSecurity(handler);