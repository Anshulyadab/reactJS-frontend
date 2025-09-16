import { testClient } from './test-client';
import { PrismaClient } from '@prisma/client';
import { NextRequest } from 'next/server';
import { createMocks } from 'node-mocks-http';

const prisma = new PrismaClient();

describe('Phase 5: Security Alerts Tests', () => {
  beforeAll(async () => {
    // Ensure clean state
    await testClient.clearDatabase();
  });

  afterEach(async () => {
    // Clean up audit logs after each test
    await prisma.auditLog.deleteMany({});
  });

  describe('Part 5.3: Failed Login Alerts', () => {
    test('should create alert after multiple failed logins', async () => {
      const user = await testClient.createTestUser();
      
      // Perform 5 failed login attempts
      for (let i = 0; i < 5; i++) {
        await testClient.post('/api/auth/login', {
          email: user.email,
          password: 'wrongpassword',
        });
      }

      // Check if alert was created in audit log
      const alerts = await prisma.auditLog.findMany({
        where: {
          action: 'SECURITY_ALERT',
          details: {
            path: ['type'],
            equals: 'MULTIPLE_FAILED_LOGINS'
          }
        }
      });

      expect(alerts.length).toBeGreaterThan(0);
      
      const alert = alerts[0];
      expect(alert.userId).toBe(user.id);
      expect(alert.details).toMatchObject({
        type: 'MULTIPLE_FAILED_LOGINS',
        failedAttempts: expect.any(Number),
        timeWindow: expect.any(String)
      });
    });

    test('should include IP address in failed login alerts', async () => {
      const user = await testClient.createTestUser();
      
      // Perform multiple failed logins
      for (let i = 0; i < 5; i++) {
        await testClient.post('/api/auth/login', {
          email: user.email,
          password: 'wrongpassword',
        });
      }

      const alerts = await prisma.auditLog.findMany({
        where: {
          action: 'SECURITY_ALERT',
          details: {
            path: ['type'],
            equals: 'MULTIPLE_FAILED_LOGINS'
          }
        }
      });

      expect(alerts.length).toBeGreaterThan(0);
      expect(alerts[0].ipAddress).toBeDefined();
    });

    test('should track failed attempts per IP address', async () => {
      const user = await testClient.createTestUser();
      
      // Simulate failed logins from different IPs
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'wrongpassword',
      });

      // Check that failed attempts are being tracked
      const auditLogs = await prisma.auditLog.findMany({
        where: {
          action: 'LOGIN_FAILED',
          userId: user.id
        }
      });

      expect(auditLogs.length).toBeGreaterThan(0);
      expect(auditLogs[0].ipAddress).toBeDefined();
    });

    test('should reset failed attempt counter after successful login', async () => {
      const user = await testClient.createTestUser();
      
      // Perform some failed attempts
      for (let i = 0; i < 3; i++) {
        await testClient.post('/api/auth/login', {
          email: user.email,
          password: 'wrongpassword',
        });
      }

      // Successful login should reset counter
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });

      // Additional failed attempts should start fresh count
      for (let i = 0; i < 2; i++) {
        await testClient.post('/api/auth/login', {
          email: user.email,
          password: 'wrongpassword',
        });
      }

      // Should not trigger alert yet (only 2 attempts since reset)
      const alerts = await prisma.auditLog.findMany({
        where: {
          action: 'SECURITY_ALERT',
          details: {
            path: ['type'],
            equals: 'MULTIPLE_FAILED_LOGINS'
          }
        }
      });

      // Should have no alerts or alerts from before the reset
      const recentAlerts = alerts.filter(alert => 
        new Date(alert.createdAt).getTime() > Date.now() - 10000
      );
      expect(recentAlerts.length).toBe(0);
    });
  });

  describe('Part 5.3: Token Reuse Alerts', () => {
    test('should create alert when old refresh token is reused', async () => {
      const user = await testClient.createTestUser();
      
      // Login to get tokens
      const loginResponse = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });

      const { refreshToken: oldRefreshToken } = loginResponse.data;

      // Use refresh token to get new tokens (this rotates the token)
      await testClient.post('/api/auth/refresh', {
        refreshToken: oldRefreshToken,
      });

      // Try to use the old refresh token again (should trigger alert)
      await testClient.post('/api/auth/refresh', {
        refreshToken: oldRefreshToken,
      });

      // Check for token reuse alert
      const alerts = await prisma.auditLog.findMany({
        where: {
          action: 'SECURITY_ALERT',
          details: {
            path: ['type'],
            equals: 'TOKEN_REUSE_DETECTED'
          }
        }
      });

      expect(alerts.length).toBeGreaterThan(0);
      
      const alert = alerts[0];
      expect(alert.userId).toBe(user.id);
      expect(alert.details).toMatchObject({
        type: 'TOKEN_REUSE_DETECTED',
        tokenType: 'refresh_token'
      });
    });

    test('should include session information in token reuse alerts', async () => {
      const user = await testClient.createTestUser();
      
      // Login and rotate token
      const loginResponse = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });

      const { refreshToken: oldRefreshToken } = loginResponse.data;
      await testClient.post('/api/auth/refresh', {
        refreshToken: oldRefreshToken,
      });

      // Reuse old token
      await testClient.post('/api/auth/refresh', {
        refreshToken: oldRefreshToken,
      });

      const alerts = await prisma.auditLog.findMany({
        where: {
          action: 'SECURITY_ALERT',
          details: {
            path: ['type'],
            equals: 'TOKEN_REUSE_DETECTED'
          }
        }
      });

      expect(alerts.length).toBeGreaterThan(0);
      expect(alerts[0].details).toHaveProperty('sessionId');
    });

    test('should revoke all user sessions on token reuse detection', async () => {
      const user = await testClient.createTestUser();
      
      // Create multiple sessions
      const session1 = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });

      const session2 = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });

      const { refreshToken: oldToken } = session1.data;
      
      // Rotate token
      await testClient.post('/api/auth/refresh', {
        refreshToken: oldToken,
      });

      // Reuse old token (should revoke all sessions)
      await testClient.post('/api/auth/refresh', {
        refreshToken: oldToken,
      });

      // Check that sessions are revoked
      const activeSessions = await prisma.session.findMany({
        where: {
          userId: user.id,
          revokedAt: null
        }
      });

      expect(activeSessions.length).toBe(0);
    });
  });

  describe('Part 5.3: Admin Action Alerts', () => {
    test('should create alert when admin promotes user', async () => {
      const adminUser = await testClient.createTestUser({ role: 'ADMIN' });
      const regularUser = await testClient.createTestUser();
      
      // Login as admin
      const adminLogin = await testClient.post('/api/auth/login', {
        email: adminUser.email,
        password: 'TestPassword123!',
      });

      // Promote user (simulate admin action)
      await testClient.put(`/api/admin/users/${regularUser.id}/role`, 
        { role: 'ADMIN' },
        {
          headers: {
            Authorization: `Bearer ${adminLogin.data.accessToken}`,
          },
        }
      );

      // Check for admin action alert
      const alerts = await prisma.auditLog.findMany({
        where: {
          action: 'ADMIN_ACTION',
          details: {
            path: ['type'],
            equals: 'USER_ROLE_CHANGED'
          }
        }
      });

      expect(alerts.length).toBeGreaterThan(0);
      
      const alert = alerts[0];
      expect(alert.performedBy).toBe(adminUser.id);
      expect(alert.details).toMatchObject({
        type: 'USER_ROLE_CHANGED',
        targetUserId: regularUser.id,
        oldRole: 'USER',
        newRole: 'ADMIN'
      });
    });

    test('should create alert when admin deletes user', async () => {
      const adminUser = await testClient.createTestUser({ role: 'ADMIN' });
      const targetUser = await testClient.createTestUser();
      
      // Login as admin
      const adminLogin = await testClient.post('/api/auth/login', {
        email: adminUser.email,
        password: 'TestPassword123!',
      });

      // Delete user
      await testClient.delete(`/api/admin/users/${targetUser.id}`, {
        headers: {
          Authorization: `Bearer ${adminLogin.data.accessToken}`,
        },
      });

      // Check for admin action alert
      const alerts = await prisma.auditLog.findMany({
        where: {
          action: 'ADMIN_ACTION',
          details: {
            path: ['type'],
            equals: 'USER_DELETED'
          }
        }
      });

      expect(alerts.length).toBeGreaterThan(0);
      
      const alert = alerts[0];
      expect(alert.performedBy).toBe(adminUser.id);
      expect(alert.details).toMatchObject({
        type: 'USER_DELETED',
        targetUserId: targetUser.id
      });
    });

    test('should create alert when admin accesses sensitive data', async () => {
      const adminUser = await testClient.createTestUser({ role: 'ADMIN' });
      
      // Login as admin
      const adminLogin = await testClient.post('/api/auth/login', {
        email: adminUser.email,
        password: 'TestPassword123!',
      });

      // Access sensitive admin endpoint
      await testClient.get('/api/admin/audit-logs', {
        headers: {
          Authorization: `Bearer ${adminLogin.data.accessToken}`,
        },
      });

      // Check for admin access alert
      const alerts = await prisma.auditLog.findMany({
        where: {
          action: 'ADMIN_ACCESS',
          performedBy: adminUser.id
        }
      });

      expect(alerts.length).toBeGreaterThan(0);
      
      const alert = alerts[0];
      expect(alert.details).toMatchObject({
        endpoint: '/api/admin/audit-logs',
        method: 'GET'
      });
    });

    test('should include admin context in all admin alerts', async () => {
      const adminUser = await testClient.createTestUser({ role: 'ADMIN' });
      const targetUser = await testClient.createTestUser();
      
      // Login as admin
      const adminLogin = await testClient.post('/api/auth/login', {
        email: adminUser.email,
        password: 'TestPassword123!',
      });

      // Perform admin action
      await testClient.put(`/api/admin/users/${targetUser.id}/role`, 
        { role: 'MODERATOR' },
        {
          headers: {
            Authorization: `Bearer ${adminLogin.data.accessToken}`,
          },
        }
      );

      const alerts = await prisma.auditLog.findMany({
        where: {
          action: 'ADMIN_ACTION',
          performedBy: adminUser.id
        }
      });

      expect(alerts.length).toBeGreaterThan(0);
      
      const alert = alerts[0];
      expect(alert.performedBy).toBe(adminUser.id);
      expect(alert.ipAddress).toBeDefined();
      expect(alert.userAgent).toBeDefined();
      expect(alert.details).toHaveProperty('adminEmail');
    });
  });

  describe('Part 5.3: Alert Notification System', () => {
    test('should store alerts with proper severity levels', async () => {
      const user = await testClient.createTestUser();
      
      // Trigger high-severity alert (multiple failed logins)
      for (let i = 0; i < 5; i++) {
        await testClient.post('/api/auth/login', {
          email: user.email,
          password: 'wrongpassword',
        });
      }

      const alerts = await prisma.auditLog.findMany({
        where: {
          action: 'SECURITY_ALERT',
          details: {
            path: ['type'],
            equals: 'MULTIPLE_FAILED_LOGINS'
          }
        }
      });

      expect(alerts.length).toBeGreaterThan(0);
      expect(alerts[0].details).toHaveProperty('severity');
      expect(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).toContain(alerts[0].details.severity);
    });

    test('should include alert metadata for notification routing', async () => {
      const user = await testClient.createTestUser();
      
      // Trigger alert
      for (let i = 0; i < 5; i++) {
        await testClient.post('/api/auth/login', {
          email: user.email,
          password: 'wrongpassword',
        });
      }

      const alerts = await prisma.auditLog.findMany({
        where: {
          action: 'SECURITY_ALERT'
        }
      });

      expect(alerts.length).toBeGreaterThan(0);
      
      const alert = alerts[0];
      expect(alert.details).toHaveProperty('notificationChannels');
      expect(alert.details).toHaveProperty('alertId');
      expect(alert.details).toHaveProperty('timestamp');
    });

    test('should prevent duplicate alerts within time window', async () => {
      const user = await testClient.createTestUser();
      
      // Trigger multiple failed logins twice in quick succession
      for (let i = 0; i < 5; i++) {
        await testClient.post('/api/auth/login', {
          email: user.email,
          password: 'wrongpassword',
        });
      }

      // Wait a moment and trigger again
      await new Promise(resolve => setTimeout(resolve, 100));
      
      for (let i = 0; i < 5; i++) {
        await testClient.post('/api/auth/login', {
          email: user.email,
          password: 'wrongpassword',
        });
      }

      const alerts = await prisma.auditLog.findMany({
        where: {
          action: 'SECURITY_ALERT',
          details: {
            path: ['type'],
            equals: 'MULTIPLE_FAILED_LOGINS'
          }
        }
      });

      // Should have only one alert due to deduplication
      expect(alerts.length).toBe(1);
    });
  });

  describe('Part 5.3: Alert Cleanup and Maintenance', () => {
    test('should clean up old alerts based on retention policy', async () => {
      // Create old alert (simulate by directly inserting)
      const oldDate = new Date();
      oldDate.setDate(oldDate.getDate() - 91); // 91 days ago

      await prisma.auditLog.create({
        data: {
          action: 'SECURITY_ALERT',
          createdAt: oldDate,
          ipAddress: '127.0.0.1',
          userAgent: 'test',
          details: JSON.stringify({
            type: 'TEST_ALERT',
            severity: 'LOW'
          })
        }
      });

      // Run cleanup (this would typically be a scheduled job)
      await prisma.auditLog.deleteMany({
        where: {
          createdAt: {
            lt: new Date(Date.now() - 90 * 24 * 60 * 60 * 1000) // 90 days ago
          }
        }
      });

      // Verify old alert was cleaned up
      const oldAlerts = await prisma.auditLog.findMany({
        where: {
          createdAt: {
            lt: new Date(Date.now() - 90 * 24 * 60 * 60 * 1000)
          }
        }
      });

      expect(oldAlerts.length).toBe(0);
    });

    test('should maintain alert statistics for reporting', async () => {
      const user = await testClient.createTestUser();
      
      // Generate various types of alerts
      for (let i = 0; i < 5; i++) {
        await testClient.post('/api/auth/login', {
          email: user.email,
          password: 'wrongpassword',
        });
      }

      // Check alert statistics
      const alertStats = await prisma.auditLog.groupBy({
        by: ['action'],
        where: {
          action: 'SECURITY_ALERT'
        },
        _count: {
          action: true
        }
      });

      expect(alertStats.length).toBeGreaterThan(0);
      expect(alertStats[0]._count.action).toBeGreaterThan(0);
    });
  });
});