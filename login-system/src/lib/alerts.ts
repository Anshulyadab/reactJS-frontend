import { logger, logSecurityEvent } from './logger';
import { recordSecurityEvent } from './metrics';
import { PrismaClient } from '@prisma/client';
const prisma = new PrismaClient();

// Alert configuration
const ALERT_CONFIG = {
  FAILED_LOGIN_THRESHOLD: 3, // Failed attempts in 15 minutes
  FAILED_LOGIN_WINDOW: 15 * 60 * 1000, // 15 minutes in milliseconds
  TOKEN_REUSE_THRESHOLD: 3, // Token reuse attempts in 5 minutes
  TOKEN_REUSE_WINDOW: 5 * 60 * 1000, // 5 minutes in milliseconds
  ADMIN_ACTION_COOLDOWN: 60 * 1000, // 1 minute between admin actions
};

// In-memory tracking (in production, use Redis or database)
const failedLoginAttempts = new Map<string, { count: number; firstAttempt: number; lastAttempt: number }>();
const tokenReuseAttempts = new Map<string, { count: number; firstAttempt: number; lastAttempt: number }>();
const adminActionHistory = new Map<string, number>(); // userId -> lastActionTime

// Alert types
export type AlertType = 
  | 'SUSPICIOUS_LOGIN_ACTIVITY'
  | 'TOKEN_REUSE_DETECTED'
  | 'RAPID_ADMIN_ACTIONS'
  | 'BRUTE_FORCE_ATTEMPT'
  | 'MULTIPLE_FAILED_LOGINS'
  | 'ACCOUNT_TAKEOVER_ATTEMPT'
  | 'PRIVILEGE_ESCALATION_ATTEMPT';

export interface SecurityAlert {
  type: AlertType;
  severity: 'low' | 'medium' | 'high' | 'critical';
  description: string;
  metadata: Record<string, any>;
  timestamp: Date;
  requestId?: string;
}

// Alert handlers
const alertHandlers: Array<(alert: SecurityAlert) => Promise<void>> = [];

export const registerAlertHandler = (handler: (alert: SecurityAlert) => Promise<void>) => {
  alertHandlers.push(handler);
};

// Database alert handler - stores alerts in audit log
registerAlertHandler(async (alert: SecurityAlert) => {
  try {
    await prisma.auditLog.create({
      data: {
        action: 'SECURITY_ALERT',
        userId: alert.metadata.userId || null,
        adminId: alert.metadata.adminUserId || null,
        ipAddress: alert.metadata.ipAddress || '127.0.0.1',
        userAgent: alert.metadata.userAgent || 'system',
        details: JSON.stringify({
          type: alert.type,
          severity: alert.severity.toUpperCase(),
          description: alert.description,
          ...alert.metadata,
          alertId: `alert_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`,
          timestamp: alert.timestamp.toISOString(),
          notificationChannels: ['email', 'slack']
        }),
        createdAt: alert.timestamp
      }
    });
  } catch (error) {
    logger.error({ error: (error as Error).message }, 'Failed to store alert in database');
  }
});

// Default console alert handler
registerAlertHandler(async (alert: SecurityAlert) => {
  const logLevel = alert.severity === 'critical' || alert.severity === 'high' ? 'error' : 'warn';
  logger[logLevel]({
    alert: alert.type,
    severity: alert.severity,
    description: alert.description,
    metadata: alert.metadata,
    timestamp: alert.timestamp,
    requestId: alert.requestId
  }, `Security Alert: ${alert.type}`);
});

// Trigger alert function
const triggerAlert = async (alert: SecurityAlert) => {
  // Record metrics
  recordSecurityEvent(alert.type, alert.severity === 'critical' ? 'high' : alert.severity);
  
  // Log security event
  if (alert.requestId) {
    logSecurityEvent(alert.requestId, alert.type, alert.severity === 'critical' ? 'high' : alert.severity, {
      description: alert.description,
      metadata: alert.metadata
    });
  }
  
  // Execute all alert handlers
  await Promise.all(alertHandlers.map(handler => 
    handler(alert).catch(error => 
      logger.error({ error: error.message }, 'Alert handler failed')
    )
  ));
};

// Failed login monitoring
export const trackFailedLogin = async (ipAddress: string, email?: string, requestId?: string) => {
  const now = Date.now();
  const key = ipAddress;
  
  const existing = failedLoginAttempts.get(key);
  
  if (!existing) {
    failedLoginAttempts.set(key, { count: 1, firstAttempt: now, lastAttempt: now });
    return;
  }
  
  // Reset if outside window
  if (now - existing.firstAttempt > ALERT_CONFIG.FAILED_LOGIN_WINDOW) {
    failedLoginAttempts.set(key, { count: 1, firstAttempt: now, lastAttempt: now });
    return;
  }
  
  // Increment count
  existing.count++;
  existing.lastAttempt = now;
  
  // Check threshold
  if (existing.count >= ALERT_CONFIG.FAILED_LOGIN_THRESHOLD) {
    await triggerAlert({
      type: 'MULTIPLE_FAILED_LOGINS',
      severity: 'high',
      description: `Multiple failed login attempts detected from IP ${ipAddress}`,
      metadata: {
        ipAddress,
        email,
        attemptCount: existing.count,
        timeWindow: ALERT_CONFIG.FAILED_LOGIN_WINDOW / 1000 / 60, // minutes
        firstAttempt: new Date(existing.firstAttempt),
        lastAttempt: new Date(existing.lastAttempt),
        failedAttempts: existing.count
      },
      timestamp: new Date(),
      requestId
    });
  }
};

// Token reuse monitoring
export const trackTokenReuse = async (tokenHash: string, userId: string, ipAddress: string, requestId?: string) => {
  const now = Date.now();
  const key = `${tokenHash}:${userId}`;
  
  const existing = tokenReuseAttempts.get(key);
  
  if (!existing) {
    tokenReuseAttempts.set(key, { count: 1, firstAttempt: now, lastAttempt: now });
    return;
  }
  
  // Reset if outside window
  if (now - existing.firstAttempt > ALERT_CONFIG.TOKEN_REUSE_WINDOW) {
    tokenReuseAttempts.set(key, { count: 1, firstAttempt: now, lastAttempt: now });
    return;
  }
  
  // Increment count
  existing.count++;
  existing.lastAttempt = now;
  
  // Check threshold
  if (existing.count >= ALERT_CONFIG.TOKEN_REUSE_THRESHOLD) {
    await triggerAlert({
      type: 'TOKEN_REUSE_DETECTED',
      severity: 'critical',
      description: `Suspicious token reuse detected for user ${userId}`,
      metadata: {
        userId,
        ipAddress,
        tokenHash: tokenHash.substring(0, 8) + '...', // Partial hash for security
        reuseCount: existing.count,
        timeWindow: ALERT_CONFIG.TOKEN_REUSE_WINDOW / 1000 / 60, // minutes
        firstAttempt: new Date(existing.firstAttempt),
        lastAttempt: new Date(existing.lastAttempt)
      },
      timestamp: new Date(),
      requestId
    });
  }
};

// Admin action monitoring
export const trackAdminAction = async (
  adminUserId: string, 
  action: string, 
  targetUserId?: string, 
  ipAddress?: string,
  requestId?: string
) => {
  const now = Date.now();
  const lastAction = adminActionHistory.get(adminUserId);
  
  if (lastAction && (now - lastAction) < ALERT_CONFIG.ADMIN_ACTION_COOLDOWN) {
    await triggerAlert({
      type: 'RAPID_ADMIN_ACTIONS',
      severity: 'medium',
      description: `Rapid admin actions detected for user ${adminUserId}`,
      metadata: {
        adminUserId,
        action,
        targetUserId,
        ipAddress,
        timeSinceLastAction: now - lastAction,
        cooldownPeriod: ALERT_CONFIG.ADMIN_ACTION_COOLDOWN
      },
      timestamp: new Date(),
      requestId
    });
  }
  
  adminActionHistory.set(adminUserId, now);
  
  // Special alerts for sensitive actions
  if (action === 'PROMOTE_USER' || action === 'DELETE_USER') {
    await triggerAlert({
      type: action === 'PROMOTE_USER' ? 'PRIVILEGE_ESCALATION_ATTEMPT' : 'ACCOUNT_TAKEOVER_ATTEMPT',
      severity: 'high',
      description: `Sensitive admin action: ${action} performed by ${adminUserId}`,
      metadata: {
        adminUserId,
        action,
        targetUserId,
        ipAddress
      },
      timestamp: new Date(),
      requestId
    });
  }
};

// Suspicious login pattern detection
export const trackSuspiciousLogin = async (
  userId: string,
  ipAddress: string,
  userAgent: string,
  location?: string,
  requestId?: string
) => {
  // This would typically check against user's normal login patterns
  // For now, we'll implement basic checks
  
  // Check for unusual user agent patterns
  const suspiciousUserAgents = [
    'curl', 'wget', 'python-requests', 'postman', 'insomnia'
  ];
  
  const isSuspiciousUserAgent = suspiciousUserAgents.some(agent => 
    userAgent.toLowerCase().includes(agent)
  );
  
  if (isSuspiciousUserAgent) {
    await triggerAlert({
      type: 'SUSPICIOUS_LOGIN_ACTIVITY',
      severity: 'medium',
      description: `Login from suspicious user agent for user ${userId}`,
      metadata: {
        userId,
        ipAddress,
        userAgent,
        location,
        reason: 'Suspicious user agent detected'
      },
      timestamp: new Date(),
      requestId
    });
  }
};

// Cleanup old tracking data (should be called periodically)
export const cleanupTrackingData = () => {
  const now = Date.now();
  
  // Clean failed login attempts
  Array.from(failedLoginAttempts).forEach(([key, data]) => {
    if (now - data.lastAttempt > ALERT_CONFIG.FAILED_LOGIN_WINDOW * 2) {
      failedLoginAttempts.delete(key);
    }
  });
  
  // Clean token reuse attempts
  Array.from(tokenReuseAttempts).forEach(([key, data]) => {
    if (now - data.lastAttempt > ALERT_CONFIG.TOKEN_REUSE_WINDOW * 2) {
      tokenReuseAttempts.delete(key);
    }
  });
  
  // Clean admin action history
  adminActionHistory.forEach((lastAction, userId) => {
    if (now - lastAction > ALERT_CONFIG.ADMIN_ACTION_COOLDOWN * 10) {
      adminActionHistory.delete(userId);
    }
  });
};

// Start cleanup interval (every 30 minutes)
setInterval(cleanupTrackingData, 30 * 60 * 1000);

// Admin action logging for audit trail
export const logAdminAction = async (
  adminUserId: string,
  adminEmail: string,
  actionType: string,
  targetUserId?: string,
  ipAddress?: string,
  userAgent?: string,
  requestId?: string
) => {
  try {
    await prisma.auditLog.create({
      data: {
        action: 'ADMIN_ACTION',
        userId: targetUserId || null,
        performedBy: adminUserId,
        ipAddress: ipAddress || '127.0.0.1',
        userAgent: userAgent || 'system',
        details: JSON.stringify({
          type: actionType,
          adminEmail,
          targetUserId,
          timestamp: new Date().toISOString()
        })
      }
    });
  } catch (error) {
    logger.error({ error: (error as Error).message }, 'Failed to log admin action');
  }
};

// Admin access logging for sensitive endpoints
export const logAdminAccess = async (
  adminUserId: string,
  endpoint: string,
  method: string,
  ipAddress?: string,
  userAgent?: string,
  requestId?: string
) => {
  try {
    await prisma.auditLog.create({
      data: {
        action: 'ADMIN_ACCESS',
        performedBy: adminUserId,
        ipAddress: ipAddress || '127.0.0.1',
        userAgent: userAgent || 'system',
        details: JSON.stringify({
          endpoint,
          method,
          timestamp: new Date().toISOString()
        })
      }
    });
  } catch (error) {
    logger.error({ error: (error as Error).message }, 'Failed to log admin access');
  }
};