import { GET as getSessionsHandler, DELETE as deleteAllSessionsHandler } from '@/app/api/sessions/route';
import { DELETE as deleteSessionHandler } from '@/app/api/sessions/[id]/route';
import { POST as loginHandler } from '@/app/api/auth/login/route';
import { POST as refreshHandler } from '@/app/api/auth/refresh/route';
import { POST as signupHandler } from '@/app/api/auth/signup/route';
import { prisma } from '@/lib/prisma';
import { createMocks } from 'node-mocks-http';
import { NextRequest } from 'next/server';
import jwt from 'jsonwebtoken';

describe('Phase 3: Session Management Tests', () => {
  const timestamp = Date.now();
  const testUser = {
    username: `testsessionuser${timestamp}`,
    email: `testsession${timestamp}@example.com`,
    password: 'Password123!'
  };

  let userId: string;
  let accessToken: string;
  let refreshToken: string;
  let sessionId: string;

  beforeAll(async () => {
    // Clean up and create test user
    await prisma.user.deleteMany({
      where: { email: testUser.email }
    });

    const { req: signupReq } = createMocks({
      method: 'POST',
      body: testUser,
    });

    const signupResponse = await signupHandler(signupReq as unknown as unknown as NextRequest);
    const signupData = await signupResponse.json();
    
    expect(signupResponse.status).toBe(201);
    userId = signupData.id;
  });

  afterAll(async () => {
    await prisma.user.deleteMany({
      where: { email: testUser.email }
    });
  });

  describe('Part 3.3 - Session Tracking', () => {
    test('Login should create new session row in DB', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'User-Agent': 'Test Browser 1.0',
          'X-Forwarded-For': '192.168.1.100'
        },
        body: {
          email: testUser.email,
          password: testUser.password
        },
      });

      const response = await loginHandler(req as unknown as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.accessToken).toBeTruthy();
      expect(data.refreshToken).toBeTruthy();

      accessToken = data.accessToken;
      refreshToken = data.refreshToken;

      // Verify session was created in DB
      const sessions = await prisma.session.findMany({
        where: { userId }
      });

      expect(sessions.length).toBe(1);
      
      const session = sessions[0];
      sessionId = session.id;
      
      expect(session.userAgent).toBe('Test Browser 1.0');
      expect(session.ipAddress).toBe('192.168.1.100');
      expect(session.revoked).toBe(false);
      expect(session.createdAt).toBeTruthy();
      expect(session.lastSeen).toBeTruthy();

      // Verify JTI matches
      const decoded = jwt.decode(refreshToken) as any;
      expect(session.jti).toBe(decoded.jti);
    });

    test('Refresh token should update lastSeen', async () => {
      // Get initial lastSeen
      const initialSession = await prisma.session.findUnique({
        where: { id: sessionId }
      });
      const initialLastSeen = initialSession?.lastSeen;

      // Wait a moment to ensure timestamp difference
      await new Promise(resolve => setTimeout(resolve, 1000));

      const { req } = createMocks({
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${refreshToken}`,
          'Content-Type': 'application/json'
        },
      });

      const response = await refreshHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.accessToken).toBeTruthy();

      // Verify lastSeen was updated
      const updatedSession = await prisma.session.findUnique({
        where: { id: sessionId }
      });

      expect(updatedSession?.lastSeen).toBeTruthy();
      expect(updatedSession?.lastSeen.getTime()).toBeGreaterThan(
        initialLastSeen?.getTime() || 0
      );
    });

    test('GET /api/sessions should return active sessions', async () => {
      const { req } = createMocks({
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${accessToken}`,
        },
      });

      const response = await getSessionsHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(Array.isArray(data.sessions)).toBe(true);
      expect(data.sessions.length).toBe(1);

      const session = data.sessions[0];
      expect(session.id).toBe(sessionId);
      expect(session.userAgent).toBe('Test Browser 1.0');
      expect(session.ipAddress).toBe('192.168.1.100');
      expect(session.current).toBe(true);
      expect(session.createdAt).toBeTruthy();
      expect(session.lastSeen).toBeTruthy();
    });

    test('Multiple logins should create multiple sessions', async () => {
      // Create second session
      const { req: loginReq2 } = createMocks({
        method: 'POST',
        headers: {
          'User-Agent': 'Test Browser 2.0',
          'X-Forwarded-For': '192.168.1.101'
        },
        body: {
          email: testUser.email,
          password: testUser.password
        },
      });

      const loginResponse2 = await loginHandler(loginReq2 as unknown as NextRequest);
      const loginData2 = await loginResponse2.json();

      expect(loginResponse2.status).toBe(200);

      // Verify two sessions exist
      const sessions = await prisma.session.findMany({
        where: { userId, revoked: false }
      });

      expect(sessions.length).toBe(2);
    });

    test('DELETE /api/sessions/:id should revoke specific session', async () => {
      // Get all sessions to find one to delete
      const sessions = await prisma.session.findMany({
        where: { userId, revoked: false }
      });
      
      const sessionToDelete = sessions.find(s => s.id !== sessionId);
      expect(sessionToDelete).toBeTruthy();

      const { req } = createMocks({
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${accessToken}`,
        },
      });

      // Mock the dynamic route parameter
      const response = await deleteSessionHandler(
        req as unknown as NextRequest,
        { params: { id: sessionToDelete!.id } }
      );
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.message).toContain('revoked');

      // Verify session is marked as revoked
      const revokedSession = await prisma.session.findUnique({
        where: { id: sessionToDelete!.id }
      });
      expect(revokedSession?.revoked).toBe(true);
    });

    test('DELETE /api/sessions should revoke all sessions except current', async () => {
      // Create another session first
      const { req: loginReq3 } = createMocks({
        method: 'POST',
        headers: {
          'User-Agent': 'Test Browser 3.0',
          'X-Forwarded-For': '192.168.1.102'
        },
        body: {
          email: testUser.email,
          password: testUser.password
        },
      });

      await loginHandler(loginReq3 as unknown as NextRequest);

      // Now revoke all sessions
      const { req } = createMocks({
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${accessToken}`,
        },
      });

      const response = await deleteAllSessionsHandler(req as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.message).toContain('revoked');

      // Verify current session is still active
      const currentSession = await prisma.session.findUnique({
        where: { id: sessionId }
      });
      expect(currentSession?.revoked).toBe(false);

      // Verify other sessions are revoked
      const allSessions = await prisma.session.findMany({
        where: { userId }
      });
      const activeSessions = allSessions.filter(s => !s.revoked);
      expect(activeSessions.length).toBe(1);
      expect(activeSessions[0].id).toBe(sessionId);
    });

    test('Revoked session cannot refresh tokens', async () => {
      // First, create a new session to revoke
      const { req: loginReq } = createMocks({
        method: 'POST',
        headers: {
          'User-Agent': 'Test Browser 4.0',
          'X-Forwarded-For': '192.168.1.103'
        },
        body: {
          email: testUser.email,
          password: testUser.password
        },
      });

      const loginResponse = await loginHandler(loginReq as unknown as NextRequest);
      const loginData = await loginResponse.json();
      const newRefreshToken = loginData.refreshToken;

      // Get the session ID for this new token
      const decoded = jwt.decode(newRefreshToken) as any;
      const newSessionId = (await prisma.session.findFirst({
        where: { jti: decoded.jti }
      }))?.id;

      // Revoke this session
      await prisma.session.update({
        where: { id: newSessionId },
        data: { revoked: true }
      });

      // Try to use the revoked refresh token
      const { req: refreshReq } = createMocks({
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${newRefreshToken}`,
          'Content-Type': 'application/json'
        },
      });

      const refreshResponse = await refreshHandler(refreshReq as unknown as NextRequest);
      const refreshData = await refreshResponse.json();

      expect(refreshResponse.status).toBe(401);
      expect(refreshData.error).toContain('Invalid');
    });
  });

  describe('Session Security Verification', () => {
    test('Session should contain proper tracking information', async () => {
      const session = await prisma.session.findUnique({
        where: { id: sessionId }
      });

      expect(session).toBeTruthy();
      expect(session?.userId).toBe(userId);
      expect(session?.jti).toBeTruthy();
      expect(session?.userAgent).toBeTruthy();
      expect(session?.ipAddress).toBeTruthy();
      expect(session?.createdAt).toBeTruthy();
      expect(session?.lastSeen).toBeTruthy();
      expect(session?.revoked).toBe(false);
    });

    test('JTI should match between refresh token and session', async () => {
      const decoded = jwt.decode(refreshToken) as any;
      const session = await prisma.session.findUnique({
        where: { id: sessionId }
      });

      expect(session?.jti).toBe(decoded.jti);
    });

    test('Session isolation - user can only see their own sessions', async () => {
      // Create another user
      const otherUser = {
        username: 'otheruser',
        email: 'other@example.com',
        password: 'Password123!'
      };

      await prisma.user.deleteMany({
        where: { email: otherUser.email }
      });

      const { req: signupReq } = createMocks({
        method: 'POST',
        body: otherUser,
      });

      await signupHandler(signupReq as unknown as NextRequest);

      // Login as other user
      const { req: loginReq } = createMocks({
        method: 'POST',
        body: {
          email: otherUser.email,
          password: otherUser.password
        },
      });

      const loginResponse = await loginHandler(loginReq as unknown as NextRequest);
      const loginData = await loginResponse.json();
      const otherAccessToken = loginData.accessToken;

      // Try to get sessions as other user
      const { req: getSessionsReq } = createMocks({
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${otherAccessToken}`,
        },
      });

      const response = await getSessionsHandler(getSessionsReq as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.sessions.length).toBe(1); // Should only see their own session
      expect(data.sessions[0].id).not.toBe(sessionId); // Should not see test user's session

      // Cleanup
      await prisma.user.deleteMany({
        where: { email: otherUser.email }
      });
    });
  });
});
