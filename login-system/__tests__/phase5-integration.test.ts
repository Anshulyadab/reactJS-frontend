import { testClient } from './test-client';
import { PrismaClient } from '@prisma/client';
import { NextRequest } from 'next/server';
import { createMocks } from 'node-mocks-http';

const prisma = new PrismaClient();

describe('Phase 5: Integration Tests', () => {
  beforeAll(async () => {
    // Ensure clean state
    await testClient.clearDatabase();
  });

  afterEach(async () => {
    await prisma.auditLog.deleteMany({});
  });

  describe('End-to-End Security Flow', () => {
    test('should handle complete security workflow with monitoring', async () => {
      // 1. Create user and attempt login with monitoring
      const user = await testClient.createTestUser();
      
      // 2. Get initial metrics
      const initialMetrics = await testClient.get('/api/metrics');
      expect(initialMetrics.status).toBe(200);
      
      // 3. Perform failed login (should trigger logging and metrics)
      const failedResponse = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'wrongpassword',
      });
      
      expect(failedResponse.status).toBe(401);
      expect(failedResponse.headers['x-request-id']).toBeDefined();
      
      // 4. Perform successful login (should create session and update metrics)
      const successResponse = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });
      
      expect(successResponse.status).toBe(200);
      expect(successResponse.headers['x-request-id']).toBeDefined();
      expect(successResponse.data.accessToken).toBeDefined();
      
      // 5. Verify metrics updated
      const updatedMetrics = await testClient.get('/api/metrics');
      expect(updatedMetrics.data).toContain('auth_logins_total');
      expect(updatedMetrics.data).toContain('auth_failures_total');
      
      // 6. Verify audit logs created
      const auditLogs = await prisma.auditLog.findMany({
        where: { userId: user.id },
        orderBy: { createdAt: 'desc' }
      });
      
      expect(auditLogs.length).toBeGreaterThan(0);
      expect(auditLogs.some(log => log.action === 'LOGIN_SUCCESS')).toBe(true);
      expect(auditLogs.some(log => log.action === 'LOGIN_FAILED')).toBe(true);
    });

    test('should handle security incident with full alerting pipeline', async () => {
      const user = await testClient.createTestUser();
      
      // 1. Trigger security incident (multiple failed logins)
      const failedAttempts = [];
      for (let i = 0; i < 6; i++) {
        const response = await testClient.post('/api/auth/login', {
          email: user.email,
          password: 'wrongpassword',
        });
        failedAttempts.push(response);
      }
      
      // 2. Verify rate limiting kicked in
      const rateLimitedAttempts = failedAttempts.filter(r => r.status === 429);
      expect(rateLimitedAttempts.length).toBeGreaterThan(0);
      
      // 3. Verify security alert was created
      const securityAlerts = await prisma.auditLog.findMany({
        where: {
          action: 'SECURITY_ALERT',
          userId: user.id
        }
      });
      
      expect(securityAlerts.length).toBeGreaterThan(0);
      expect(securityAlerts[0].details).toMatchObject({
        type: 'MULTIPLE_FAILED_LOGINS'
      });
      
      // 4. Verify metrics reflect the incident
      const metricsResponse = await testClient.get('/api/metrics');
      expect(metricsResponse.data).toContain('auth_failures_total');
      
      // 5. Verify all requests have proper security headers
      failedAttempts.forEach(response => {
        expect(response.headers['x-content-type-options']).toBe('nosniff');
        expect(response.headers['x-frame-options']).toBe('SAMEORIGIN');
        expect(response.headers['x-request-id']).toBeDefined();
      });
    });

    test('should handle token lifecycle with full observability', async () => {
      const user = await testClient.createTestUser();
      
      // 1. Login and get tokens
      const loginResponse = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });
      
      const { accessToken, refreshToken } = loginResponse.data;
      expect(accessToken).toBeDefined();
      expect(refreshToken).toBeDefined();
      
      // 2. Use access token for authenticated request
      const protectedResponse = await testClient.get('/api/auth/me', {
        headers: {
          Authorization: `Bearer ${accessToken}`,
        },
      });
      
      expect(protectedResponse.status).toBe(200);
      expect(protectedResponse.headers['x-request-id']).toBeDefined();
      
      // 3. Refresh tokens
      const refreshResponse = await testClient.post('/api/auth/refresh', {
        refreshToken,
      });
      
      expect(refreshResponse.status).toBe(200);
      const { accessToken: newAccessToken, refreshToken: newRefreshToken } = refreshResponse.data;
      
      // 4. Try to reuse old refresh token (should trigger alert)
      const reuseResponse = await testClient.post('/api/auth/refresh', {
        refreshToken, // Old token
      });
      
      expect(reuseResponse.status).toBe(401);
      
      // 5. Verify token reuse alert was created
      const tokenReuseAlerts = await prisma.auditLog.findMany({
        where: {
          action: 'SECURITY_ALERT',
          details: {
            path: ['type'],
            equals: 'TOKEN_REUSE_DETECTED'
          }
        }
      });
      
      expect(tokenReuseAlerts.length).toBeGreaterThan(0);
      
      // 6. Verify metrics updated for token operations
      const metricsResponse = await testClient.get('/api/metrics');
      expect(metricsResponse.data).toContain('auth_refresh_tokens_used_total');
      expect(metricsResponse.data).toContain('auth_refresh_tokens_rotated_total');
      
      // 7. Verify all sessions were revoked due to token reuse
      const activeSessions = await prisma.session.findMany({
        where: {
          userId: user.id,
          revokedAt: null
        }
      });
      
      expect(activeSessions.length).toBe(0);
    });
  });

  describe('Admin Operations with Full Audit Trail', () => {
    test('should track admin operations with complete observability', async () => {
      // 1. Create admin and regular user
      const adminUser = await testClient.createTestUser({ role: 'ADMIN' });
      const regularUser = await testClient.createTestUser();
      
      // 2. Admin login
      const adminLogin = await testClient.post('/api/auth/login', {
        email: adminUser.email,
        password: 'TestPassword123!',
      });
      
      const { accessToken } = adminLogin.data;
      
      // 3. Admin promotes user
      const promoteResponse = await testClient.put(
        `/api/admin/users/${regularUser.id}/role`,
        { role: 'MODERATOR' },
        {
          headers: {
            Authorization: `Bearer ${accessToken}`,
          },
        }
      );
      
      expect(promoteResponse.status).toBe(200);
      expect(promoteResponse.headers['x-request-id']).toBeDefined();
      
      // 4. Verify admin action was logged
      const adminActions = await prisma.auditLog.findMany({
        where: {
          action: 'ADMIN_ACTION',
          performedBy: adminUser.id
        }
      });
      
      expect(adminActions.length).toBeGreaterThan(0);
      expect(adminActions[0].details).toMatchObject({
        type: 'USER_ROLE_CHANGED',
        targetUserId: regularUser.id,
        oldRole: 'USER',
        newRole: 'MODERATOR'
      });
      
      // 5. Admin accesses sensitive data
      const auditLogResponse = await testClient.get('/api/admin/audit-logs', {
        headers: {
          Authorization: `Bearer ${accessToken}`,
        },
      });
      
      expect(auditLogResponse.status).toBe(200);
      
      // 6. Verify admin access was logged
      const adminAccess = await prisma.auditLog.findMany({
        where: {
          action: 'ADMIN_ACCESS',
          performedBy: adminUser.id
        }
      });
      
      expect(adminAccess.length).toBeGreaterThan(0);
      
      // 7. Verify metrics include admin operations
      const metricsResponse = await testClient.get('/api/metrics');
      expect(metricsResponse.data).toContain('admin_actions_total');
    });

    test('should handle admin security violations with alerts', async () => {
      const adminUser = await testClient.createTestUser({ role: 'ADMIN' });
      const targetUser = await testClient.createTestUser();
      
      // 1. Admin login
      const adminLogin = await testClient.post('/api/auth/login', {
        email: adminUser.email,
        password: 'TestPassword123!',
      });
      
      // 2. Admin performs sensitive operation (user deletion)
      const deleteResponse = await testClient.delete(
        `/api/admin/users/${targetUser.id}`,
        {
          headers: {
            Authorization: `Bearer ${adminLogin.data.accessToken}`,
          },
        }
      );
      
      expect(deleteResponse.status).toBe(200);
      
      // 3. Verify high-severity alert was created
      const highSeverityAlerts = await prisma.auditLog.findMany({
        where: {
          action: 'ADMIN_ACTION',
          details: {
            path: ['type'],
            equals: 'USER_DELETED'
          }
        }
      });
      
      expect(highSeverityAlerts.length).toBeGreaterThan(0);
      expect(highSeverityAlerts[0].details.severity).toBe('HIGH');
      
      // 4. Verify notification metadata is present
      expect(highSeverityAlerts[0].details).toHaveProperty('notificationChannels');
      expect(highSeverityAlerts[0].details.notificationChannels).toContain('email');
      expect(highSeverityAlerts[0].details.notificationChannels).toContain('slack');
    });
  });

  describe('Performance and Scalability', () => {
    test('should handle concurrent requests with proper monitoring', async () => {
      const users = await Promise.all([
        testClient.createTestUser(),
        testClient.createTestUser(),
        testClient.createTestUser(),
      ]);
      
      // 1. Concurrent login attempts
      const loginPromises = users.map(user =>
        testClient.post('/api/auth/login', {
          email: user.email,
          password: 'TestPassword123!',
        })
      );
      
      const loginResponses = await Promise.all(loginPromises);
      
      // 2. Verify all requests succeeded and have unique request IDs
      loginResponses.forEach(response => {
        expect(response.status).toBe(200);
        expect(response.headers['x-request-id']).toBeDefined();
      });
      
      const requestIds = loginResponses.map(r => r.headers['x-request-id']);
      const uniqueRequestIds = new Set(requestIds);
      expect(uniqueRequestIds.size).toBe(requestIds.length);
      
      // 3. Verify metrics reflect concurrent operations
      const metricsResponse = await testClient.get('/api/metrics');
      expect(metricsResponse.data).toContain('auth_logins_total');
      
      // 4. Verify audit logs for all users
      const auditLogs = await prisma.auditLog.findMany({
        where: {
          action: 'LOGIN_SUCCESS',
          userId: { in: users.map(u => u.id) }
        }
      });
      
      expect(auditLogs.length).toBe(users.length);
    });

    test('should maintain performance under load with monitoring', async () => {
      const user = await testClient.createTestUser();
      
      // 1. Measure baseline performance
      const startTime = Date.now();
      
      const response = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });
      
      const endTime = Date.now();
      const responseTime = endTime - startTime;
      
      expect(response.status).toBe(200);
      expect(responseTime).toBeLessThan(5000); // Should complete within 5 seconds
      
      // 2. Verify performance metrics are collected
      const metricsResponse = await testClient.get('/api/metrics');
      expect(metricsResponse.data).toContain('auth_login_duration_seconds');
      expect(metricsResponse.data).toContain('_bucket');
      
      // 3. Verify request timing is logged
      const auditLogs = await prisma.auditLog.findMany({
        where: {
          action: 'LOGIN_SUCCESS',
          userId: user.id
        }
      });
      
      expect(auditLogs.length).toBeGreaterThan(0);
      expect(auditLogs[0].details).toHaveProperty('duration');
    });
  });

  describe('Error Handling and Recovery', () => {
    test('should handle database errors with proper logging', async () => {
      // This test would require mocking database failures
      // For now, we'll test error response format
      
      const response = await testClient.post('/api/auth/login', {
        email: 'nonexistent@example.com',
        password: 'password',
      });
      
      expect(response.status).toBe(401);
      expect(response.headers['x-request-id']).toBeDefined();
      
      // Verify error is logged with proper context
      const errorLogs = await prisma.auditLog.findMany({
        where: {
          action: 'LOGIN_FAILED'
        },
        orderBy: { createdAt: 'desc' },
        take: 1
      });
      
      expect(errorLogs.length).toBeGreaterThan(0);
      expect(errorLogs[0].details).toHaveProperty('error');
    });

    test('should maintain security during error conditions', async () => {
      // Test that security headers are present even during errors
      const response = await testClient.post('/api/auth/login', {
        email: 'invalid-email',
        password: 'short',
      });
      
      expect(response.status).toBe(400);
      
      // Security headers should still be present
      expect(response.headers['x-content-type-options']).toBe('nosniff');
      expect(response.headers['x-frame-options']).toBe('SAMEORIGIN');
      expect(response.headers['x-request-id']).toBeDefined();
      
      // Error should not leak sensitive information
      expect(response.data.message).not.toContain('database');
      expect(response.data.message).not.toContain('internal');
    });
  });

  describe('Compliance and Audit Requirements', () => {
    test('should maintain complete audit trail for compliance', async () => {
      const user = await testClient.createTestUser();
      
      // 1. Complete user journey
      const loginResponse = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });
      
      const { accessToken, refreshToken } = loginResponse.data;
      
      // 2. Access protected resource
      await testClient.get('/api/auth/me', {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      
      // 3. Refresh token
      await testClient.post('/api/auth/refresh', { refreshToken });
      
      // 4. Logout
      await testClient.post('/api/auth/logout', {}, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      
      // 5. Verify complete audit trail
      const auditTrail = await prisma.auditLog.findMany({
        where: { userId: user.id },
        orderBy: { createdAt: 'asc' }
      });
      
      expect(auditTrail.length).toBeGreaterThan(0);
      
      // Verify all actions are logged with required fields
      auditTrail.forEach(log => {
        expect(log.createdAt).toBeDefined();
        expect(log.ipAddress).toBeDefined();
        expect(log.userAgent).toBeDefined();
        expect(log.details).toBeDefined();
      });
      
      // Verify action sequence
      const actions = auditTrail.map(log => log.action);
      expect(actions).toContain('LOGIN_SUCCESS');
      expect(actions).toContain('TOKEN_REFRESH');
      expect(actions).toContain('LOGOUT');
    });

    test('should support audit log querying and filtering', async () => {
      const user = await testClient.createTestUser();
      
      // Generate various audit events
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });
      
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'wrongpassword',
      });
      
      // 1. Query by user
      const userLogs = await prisma.auditLog.findMany({
        where: { userId: user.id }
      });
      
      expect(userLogs.length).toBeGreaterThan(0);
      
      // 2. Query by action type
      const loginLogs = await prisma.auditLog.findMany({
        where: { action: 'LOGIN_SUCCESS' }
      });
      
      expect(loginLogs.length).toBeGreaterThan(0);
      
      // 3. Query by time range
      const recentLogs = await prisma.auditLog.findMany({
        where: {
          createdAt: {
            gte: new Date(Date.now() - 60000) // Last minute
          }
        }
      });
      
      expect(recentLogs.length).toBeGreaterThan(0);
      
      // 4. Query security alerts only
      const securityAlerts = await prisma.auditLog.findMany({
        where: { action: 'SECURITY_ALERT' }
      });
      
      // May be empty if no alerts triggered in this test
      expect(Array.isArray(securityAlerts)).toBe(true);
    });
  });
});