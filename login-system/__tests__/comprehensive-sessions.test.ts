import { describe, it, expect, beforeEach, afterAll } from '@jest/globals';
import { PrismaClient } from '@prisma/client';
import { GET as getSessionsHandler, DELETE as deleteAllSessionsHandler } from '../src/app/api/sessions/route';
import { DELETE as deleteSessionHandler } from '../src/app/api/sessions/[id]/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { NextRequest } from 'next/server';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

describe('🔹 Sessions Management Comprehensive Tests', () => {
  let userAccessToken: string;
  let testUserId: string;
  let sessionIds: string[] = [];

  beforeEach(async () => {
    // Clean up test data
    await prisma.auditLog.deleteMany();
    await prisma.session.deleteMany();
    await prisma.refreshToken.deleteMany();
    await prisma.user.deleteMany();

    // Create test user
    const testUser = await prisma.user.create({
      data: {
        username: 'sessionuser',
        email: 'session@example.com',
        password: await bcrypt.hash('Password123!', 10),
        role: 'USER'
      }
    });
    testUserId = testUser.id;

    // Create multiple sessions for testing
    const session1 = await prisma.session.create({
      data: {
        userId: testUserId,
        jti: 'session-1-jti',
        ipAddress: '192.168.1.100',
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        lastSeen: new Date(),
        revoked: false
      }
    });

    const session2 = await prisma.session.create({
      data: {
        userId: testUserId,
        jti: 'session-2-jti',
        ipAddress: '192.168.1.101',
        userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
        lastSeen: new Date(Date.now() - 3600000), // 1 hour ago
        revoked: false
      }
    });

    const session3 = await prisma.session.create({
      data: {
        userId: testUserId,
        jti: 'session-3-jti',
        ipAddress: '10.0.0.50',
        userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 14_7_1 like Mac OS X)',
        lastSeen: new Date(Date.now() - 7200000), // 2 hours ago
        revoked: false
      }
    });

    sessionIds = [session1.id, session2.id, session3.id];

    // Login to get access token
    const loginRequest = new Request('http://localhost:3000/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'session@example.com',
        password: 'Password123!'
      })
    });

    const loginResponse = await loginHandler(loginRequest as unknown as NextRequest);
    const loginData = await loginResponse.json();
    userAccessToken = loginData.accessToken;
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  describe('GET /api/sessions', () => {
    it('SESSIONS-001: Should return sessions list with correct JSON structure', async () => {
      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await getSessionsHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(200);

      // JSON structure validation
      expect(data).toHaveProperty('sessions');
      expect(Array.isArray(data.sessions)).toBe(true);
      expect(data.sessions.length).toBeGreaterThan(0);

      // Session object structure validation
      const session = data.sessions[0];
      expect(session).toHaveProperty('id');
      expect(session).toHaveProperty('ipAddress');
      expect(session).toHaveProperty('userAgent');
      expect(session).toHaveProperty('createdAt');
      expect(session).toHaveProperty('lastSeen');
      expect(session).toHaveProperty('isCurrent');

      // Data type validation
      expect(typeof session.id).toBe('string');
      expect(typeof session.ipAddress).toBe('string');
      expect(typeof session.userAgent).toBe('string');
      expect(typeof session.createdAt).toBe('string');
      expect(typeof session.lastSeen).toBe('string');
      expect(typeof session.isCurrent).toBe('boolean');

      // Date format validation
      expect(new Date(session.createdAt).toISOString()).toBe(session.createdAt);
      expect(new Date(session.lastSeen).toISOString()).toBe(session.lastSeen);

      // IP address format validation
      expect(session.ipAddress).toMatch(/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/);
    });

    it('SESSIONS-002: Should return sessions ordered by lastSeen desc', async () => {
      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await getSessionsHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.sessions.length).toBeGreaterThanOrEqual(3);

      // Verify ordering by lastSeen (most recent first)
      for (let i = 0; i < data.sessions.length - 1; i++) {
        const current = new Date(data.sessions[i].lastSeen);
        const next = new Date(data.sessions[i + 1].lastSeen);
        expect(current.getTime()).toBeGreaterThanOrEqual(next.getTime());
      }
    });

    it('SESSIONS-003: Should only return active (non-revoked) sessions', async () => {
      // Revoke one session
      await prisma.session.update({
        where: { id: sessionIds[0] },
        data: { revoked: true }
      });

      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await getSessionsHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      
      // Should not include revoked session
      const returnedSessionIds = data.sessions.map((s: any) => s.id);
      expect(returnedSessionIds).not.toContain(sessionIds[0]);
      expect(returnedSessionIds).toContain(sessionIds[1]);
      expect(returnedSessionIds).toContain(sessionIds[2]);
    });

    it('SESSIONS-004: Should return 401 for missing authorization', async () => {
      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'GET',
        headers: { 'Content-Type': 'application/json' }
      });

      const response = await getSessionsHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data).toHaveProperty('error');
      expect(typeof data.error).toBe('string');
    });

    it('SESSIONS-005: Should return 401 for invalid token', async () => {
      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'GET',
        headers: {
          'Authorization': 'Bearer invalid-token',
          'Content-Type': 'application/json'
        }
      });

      const response = await getSessionsHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data).toHaveProperty('error');
    });

    it('SESSIONS-006: Should include user agent and IP address details', async () => {
      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await getSessionsHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);

      // Find our test sessions
      const windowsSession = data.sessions.find((s: any) => s.userAgent.includes('Windows'));
      const macSession = data.sessions.find((s: any) => s.userAgent.includes('Macintosh'));
      const iphoneSession = data.sessions.find((s: any) => s.userAgent.includes('iPhone'));

      expect(windowsSession).toBeTruthy();
      expect(macSession).toBeTruthy();
      expect(iphoneSession).toBeTruthy();

      expect(windowsSession.ipAddress).toBe('192.168.1.100');
      expect(macSession.ipAddress).toBe('192.168.1.101');
      expect(iphoneSession.ipAddress).toBe('10.0.0.50');
    });
  });

  describe('DELETE /api/sessions/[id]', () => {
    it('SESSIONS-007: Should revoke specific session with correct JSON response', async () => {
      const sessionToRevoke = sessionIds[0];

      const request = new Request(`http://localhost:3000/api/sessions/${sessionToRevoke}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await deleteSessionHandler(
        request as unknown as NextRequest,
        { params: { id: sessionToRevoke } }
      );
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(200);

      // JSON structure validation
      expect(data).toHaveProperty('message');
      expect(typeof data.message).toBe('string');
      expect(data.message).toContain('revoked successfully');

      // Verify session is marked as revoked in database
      const revokedSession = await prisma.session.findUnique({
        where: { id: sessionToRevoke }
      });
      expect(revokedSession?.revoked).toBe(true);
      expect(revokedSession?.revokedAt).toBeTruthy();
    });

    it('SESSIONS-008: Should return 404 for non-existent session', async () => {
      const nonExistentId = 'non-existent-session-id';

      const request = new Request(`http://localhost:3000/api/sessions/${nonExistentId}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await deleteSessionHandler(
        request as unknown as NextRequest,
        { params: { id: nonExistentId } }
      );
      const data = await response.json();

      expect(response.status).toBe(404);
      expect(data).toHaveProperty('error');
      expect(data.error).toBe('Session not found');
    });

    it('SESSIONS-009: Should return 404 for already revoked session', async () => {
      // First revoke the session
      await prisma.session.update({
        where: { id: sessionIds[1] },
        data: { revoked: true }
      });

      const request = new Request(`http://localhost:3000/api/sessions/${sessionIds[1]}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await deleteSessionHandler(
        request as unknown as NextRequest,
        { params: { id: sessionIds[1] } }
      );
      const data = await response.json();

      expect(response.status).toBe(404);
      expect(data).toHaveProperty('error');
      expect(data.error).toBe('Session not found');
    });

    it('SESSIONS-010: Should create audit log for session revocation', async () => {
      const sessionToRevoke = sessionIds[2];

      const request = new Request(`http://localhost:3000/api/sessions/${sessionToRevoke}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      await deleteSessionHandler(
        request as unknown as NextRequest,
        { params: { id: sessionToRevoke } }
      );

      // Check audit log was created
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUserId,
          action: 'SESSION_REVOKED'
        }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog!.details).toContain(sessionToRevoke);
    });

    it('SESSIONS-011: Should return 401 for missing authorization', async () => {
      const request = new Request(`http://localhost:3000/api/sessions/${sessionIds[0]}`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' }
      });

      const response = await deleteSessionHandler(
        request as unknown as NextRequest,
        { params: { id: sessionIds[0] } }
      );
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data).toHaveProperty('error');
    });
  });

  describe('DELETE /api/sessions', () => {
    it('SESSIONS-012: Should revoke all sessions with correct JSON response', async () => {
      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await deleteAllSessionsHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(200);

      // JSON structure validation
      expect(data).toHaveProperty('message');
      expect(data).toHaveProperty('revokedCount');
      expect(typeof data.message).toBe('string');
      expect(typeof data.revokedCount).toBe('number');
      expect(data.message).toContain('revoked');
      expect(data.revokedCount).toBeGreaterThan(0);

      // Verify all sessions are marked as revoked in database
      const allSessions = await prisma.session.findMany({
        where: { userId: testUserId }
      });
      expect(allSessions.every(s => s.revoked)).toBe(true);
    });

    it('SESSIONS-013: Should create audit log for bulk session revocation', async () => {
      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await deleteAllSessionsHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);

      // Check audit log was created
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUserId,
          action: 'ALL_SESSIONS_REVOKED'
        }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog!.details).toContain(data.revokedCount.toString());
    });

    it('SESSIONS-014: Should handle case with no active sessions', async () => {
      // First revoke all sessions
      await prisma.session.updateMany({
        where: { userId: testUserId },
        data: { revoked: true }
      });

      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await deleteAllSessionsHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.revokedCount).toBe(0);
      expect(data.message).toContain('0 sessions');
    });

    it('SESSIONS-015: Should return 401 for missing authorization', async () => {
      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' }
      });

      const response = await deleteAllSessionsHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data).toHaveProperty('error');
    });
  });

  describe('Sessions Security Tests', () => {
    it('SESSIONS-016: Should not allow users to access other users sessions', async () => {
      // Create another user
      const otherUser = await prisma.user.create({
        data: {
          username: 'otheruser',
          email: 'other@example.com',
          password: await bcrypt.hash('Password123!', 10),
          role: 'USER'
        }
      });

      // Create session for other user
      const otherSession = await prisma.session.create({
        data: {
          userId: otherUser.id,
          jti: 'other-session-jti',
          ipAddress: '192.168.1.200',
          userAgent: 'Other User Agent',
          lastSeen: new Date(),
          revoked: false
        }
      });

      // Try to revoke other user's session
      const request = new Request(`http://localhost:3000/api/sessions/${otherSession.id}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await deleteSessionHandler(
        request as unknown as NextRequest,
        { params: { id: otherSession.id } }
      );
      const data = await response.json();

      expect(response.status).toBe(404);
      expect(data.error).toBe('Session not found');

      // Verify other user's session is not revoked
      const unchangedSession = await prisma.session.findUnique({
        where: { id: otherSession.id }
      });
      expect(unchangedSession?.revoked).toBe(false);
    });

    it('SESSIONS-017: Should include IP address and user agent in audit logs', async () => {
      const request = new Request(`http://localhost:3000/api/sessions/${sessionIds[0]}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json',
          'X-Forwarded-For': '203.0.113.1',
          'User-Agent': 'Test-Browser/1.0'
        }
      });

      await deleteSessionHandler(
        request as unknown as NextRequest,
        { params: { id: sessionIds[0] } }
      );

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUserId,
          action: 'SESSION_REVOKED'
        }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog!.ipAddress).toBe('203.0.113.1');
      expect(auditLog!.userAgent).toBe('Test-Browser/1.0');
    });
  });

  describe('Sessions Response Headers', () => {
    it('SESSIONS-018: Should return correct content-type header', async () => {
      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await getSessionsHandler(request as unknown as NextRequest);

      expect(response.headers.get('content-type')).toBe('application/json');
    });

    it('SESSIONS-019: Should not expose sensitive server information', async () => {
      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await getSessionsHandler(request as unknown as NextRequest);

      expect(response.headers.get('server')).toBeNull();
      expect(response.headers.get('x-powered-by')).toBeNull();
    });
  });

  describe('Sessions Data Validation', () => {
    it('SESSIONS-020: Should validate session timestamps are recent', async () => {
      const request = new Request('http://localhost:3000/api/sessions', {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await getSessionsHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);

      data.sessions.forEach((session: any) => {
        const createdAt = new Date(session.createdAt);
        const lastSeen = new Date(session.lastSeen);
        const now = new Date();

        // Sessions should be created within reasonable time (24 hours for test)
        expect(now.getTime() - createdAt.getTime()).toBeLessThan(24 * 60 * 60 * 1000);
        
        // lastSeen should not be in the future
        expect(lastSeen.getTime()).toBeLessThanOrEqual(now.getTime());
        
        // lastSeen should be after or equal to createdAt
        expect(lastSeen.getTime()).toBeGreaterThanOrEqual(createdAt.getTime());
      });
    });
  });
});