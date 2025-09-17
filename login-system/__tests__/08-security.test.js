const request = require('supertest');
const { createServer } = require('http');
const { parse } = require('url');
const next = require('next');
const { PrismaClient } = require('@prisma/client');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const dev = process.env.NODE_ENV !== 'production';
const app = next({ dev });
const handle = app.getRequestHandler();

const prisma = new PrismaClient();

describe('Security Tests', () => {
  let server;
  let testUser;
  let userToken;
  let testUsers = [];

  beforeAll(async () => {
    await app.prepare();
    server = createServer((req, res) => {
      const parsedUrl = parse(req.url, true);
      handle(req, res, parsedUrl);
    });

    // Create test user
    testUser = await prisma.user.create({
      data: {
        username: 'securityuser',
        email: 'security@test.com',
        password: await bcrypt.hash('SecurityPassword123!', 12),
        role: 'USER'
      }
    });

    // Generate token
    userToken = jwt.sign(
      { userId: testUser.id, username: testUser.username, role: testUser.role },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '1h' }
    );

    // Create additional test users for comprehensive testing
    for (let i = 1; i <= 5; i++) {
      const user = await prisma.user.create({
        data: {
          username: `secuser${i}`,
          email: `sec${i}@test.com`,
          password: await bcrypt.hash(`TestPassword${i}23!`, 12),
          role: 'USER'
        }
      });
      testUsers.push(user);
    }
  });

  afterAll(async () => {
    // Cleanup
    await prisma.auditLog.deleteMany({});
    await prisma.session.deleteMany({});
    await prisma.user.deleteMany({
      where: {
        id: { in: [testUser.id, ...testUsers.map(u => u.id)] }
      }
    });
    await prisma.$disconnect();
    server.close();
  });

  describe('Security Headers Validation', () => {
    test('should include all required security headers on health endpoint', async () => {
      const res = await request(server)
        .get('/api/health')
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('status');
      expect(res.body).toHaveProperty('timestamp');

      // Security headers validation
      expect(res.headers['strict-transport-security']).toBeDefined();
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBeDefined();
      expect(res.headers['x-xss-protection']).toBeDefined();
      expect(res.headers['content-security-policy']).toBeDefined();
      expect(res.headers['referrer-policy']).toBeDefined();

      // Request tracking header
      expect(res.headers['x-request-id']).toBeDefined();
      expect(typeof res.headers['x-request-id']).toBe('string');
      expect(res.headers['x-request-id'].length).toBeGreaterThan(0);
    });

    test('should include HSTS header with proper configuration', async () => {
      const res = await request(server)
        .get('/api/health');

      const hstsHeader = res.headers['strict-transport-security'];
      expect(hstsHeader).toBeDefined();
      expect(hstsHeader).toContain('max-age=');
      expect(hstsHeader).toContain('includeSubDomains');
      expect(hstsHeader).toContain('preload');

      // Validate max-age is reasonable (at least 1 year)
      const maxAgeMatch = hstsHeader.match(/max-age=(\d+)/);
      expect(maxAgeMatch).toBeTruthy();
      const maxAge = parseInt(maxAgeMatch[1]);
      expect(maxAge).toBeGreaterThanOrEqual(31536000); // 1 year in seconds
    });

    test('should include Content Security Policy with proper directives', async () => {
      const res = await request(server)
        .get('/api/health');

      const cspHeader = res.headers['content-security-policy'];
      expect(cspHeader).toBeDefined();

      // Check for essential CSP directives
      expect(cspHeader).toContain("default-src 'self'");
      expect(cspHeader).toContain("script-src");
      expect(cspHeader).toContain("style-src");
      expect(cspHeader).toContain("img-src");
      expect(cspHeader).toContain("connect-src");
      expect(cspHeader).toContain("font-src");
      expect(cspHeader).toContain("frame-ancestors");
      expect(cspHeader).toContain("base-uri");
      expect(cspHeader).toContain("form-action");

      // Validate frame-ancestors is restrictive
      expect(cspHeader).toContain("frame-ancestors 'none'");
    });

    test('should include X-Frame-Options for clickjacking protection', async () => {
      const res = await request(server)
        .get('/api/health');

      const xFrameOptions = res.headers['x-frame-options'];
      expect(xFrameOptions).toBeDefined();
      expect(['DENY', 'SAMEORIGIN'].includes(xFrameOptions)).toBe(true);
    });

    test('should include X-Content-Type-Options for MIME sniffing protection', async () => {
      const res = await request(server)
        .get('/api/health');

      expect(res.headers['x-content-type-options']).toBe('nosniff');
    });

    test('should include X-XSS-Protection header', async () => {
      const res = await request(server)
        .get('/api/health');

      const xssProtection = res.headers['x-xss-protection'];
      expect(xssProtection).toBeDefined();
      expect(xssProtection).toContain('1');
      expect(xssProtection).toContain('mode=block');
    });

    test('should include Referrer-Policy header', async () => {
      const res = await request(server)
        .get('/api/health');

      const referrerPolicy = res.headers['referrer-policy'];
      expect(referrerPolicy).toBeDefined();
      expect(referrerPolicy).toBe('strict-origin-when-cross-origin');
    });

    test('should include Permissions-Policy header', async () => {
      const res = await request(server)
        .get('/api/health');

      const permissionsPolicy = res.headers['permissions-policy'];
      if (permissionsPolicy) {
        expect(permissionsPolicy).toContain('camera=()');
        expect(permissionsPolicy).toContain('microphone=()');
        expect(permissionsPolicy).toContain('geolocation=()');
      }
    });

    test('should apply security headers to all API endpoints', async () => {
      const endpoints = [
        '/api/auth/login',
        '/api/auth/signup',
        '/api/auth/refresh',
        '/api/profile/me',
        '/api/sessions'
      ];

      for (const endpoint of endpoints) {
        const res = await request(server)
          .get(endpoint)
          .set('Authorization', `Bearer ${userToken}`);

        // Should have security headers regardless of response status
        expect(res.headers['x-content-type-options']).toBe('nosniff');
        expect(res.headers['x-frame-options']).toBeDefined();
        expect(res.headers['strict-transport-security']).toBeDefined();
      }
    });

    test('should include security headers on error responses', async () => {
      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: 'nonexistent@test.com',
          password: 'wrongpassword'
        })
        .expect(401);

      // JSON structure validation for error
      expect(res.body).toHaveProperty('error');

      // Security headers should be present even on errors
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBeDefined();
      expect(res.headers['strict-transport-security']).toBeDefined();
      expect(res.headers['content-security-policy']).toBeDefined();
    });
  });

  describe('Cookie Security', () => {
    test('should set secure cookie flags on login', async () => {
      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'SecurityPassword123!'
        })
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('access');
      expect(typeof res.body.access).toBe('string');

      // Cookie validation
      const setCookieHeader = res.headers['set-cookie'];
      expect(setCookieHeader).toBeDefined();

      const refreshTokenCookie = Array.isArray(setCookieHeader) 
        ? setCookieHeader.find(cookie => cookie.includes('refresh'))
        : setCookieHeader;

      expect(refreshTokenCookie).toBeDefined();
      expect(refreshTokenCookie).toContain('HttpOnly');
      expect(refreshTokenCookie).toContain('SameSite=Strict');
      expect(refreshTokenCookie).toContain('Path=/');

      // In production, should also have Secure flag
      if (process.env.NODE_ENV === 'production') {
        expect(refreshTokenCookie).toContain('Secure');
      }
    });

    test('should set proper cookie expiration', async () => {
      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'SecurityPassword123!'
        })
        .expect(200);

      const setCookieHeader = res.headers['set-cookie'];
      const refreshTokenCookie = Array.isArray(setCookieHeader) 
        ? setCookieHeader.find(cookie => cookie.includes('refresh'))
        : setCookieHeader;

      expect(refreshTokenCookie).toBeDefined();
      expect(refreshTokenCookie).toContain('Max-Age=');

      // Extract Max-Age value
      const maxAgeMatch = refreshTokenCookie.match(/Max-Age=(\d+)/);
      expect(maxAgeMatch).toBeTruthy();
      const maxAge = parseInt(maxAgeMatch[1]);

      // Should be reasonable (between 1 day and 30 days)
      expect(maxAge).toBeGreaterThan(86400); // 1 day
      expect(maxAge).toBeLessThanOrEqual(2592000); // 30 days
    });

    test('should clear cookies on logout', async () => {
      // First login to get a cookie
      const loginRes = await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'SecurityPassword123!'
        })
        .expect(200);

      const loginCookie = loginRes.headers['set-cookie'];

      // Then logout
      const logoutRes = await request(server)
        .post('/api/auth/logout')
        .set('Cookie', loginCookie)
        .expect(200);

      // JSON structure validation
      expect(logoutRes.body).toHaveProperty('success');
      expect(logoutRes.body.success).toBe(true);

      // Cookie should be cleared
      const setCookieHeader = logoutRes.headers['set-cookie'];
      if (setCookieHeader) {
        const clearCookie = Array.isArray(setCookieHeader) 
          ? setCookieHeader.find(cookie => cookie.includes('refresh'))
          : setCookieHeader;

        if (clearCookie) {
          expect(clearCookie).toContain('Max-Age=0');
        }
      }
    });

    test('should not expose sensitive data in cookies', async () => {
      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: testUser.email,
          password: 'SecurityPassword123!'
        })
        .expect(200);

      const setCookieHeader = res.headers['set-cookie'];
      const cookieString = Array.isArray(setCookieHeader) 
        ? setCookieHeader.join('; ')
        : setCookieHeader;

      // Should not contain sensitive information
      expect(cookieString).not.toContain('password');
      expect(cookieString).not.toContain('SecurityPassword123!');
      expect(cookieString).not.toContain(testUser.email);
    });

    test('should handle cookie tampering gracefully', async () => {
      const res = await request(server)
        .post('/api/auth/refresh')
        .set('Cookie', 'refresh_token=tampered-invalid-token')
        .expect(401);

      // JSON structure validation for error
      expect(res.body).toHaveProperty('error');

      // Should still include security headers
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBeDefined();
    });
  });

  describe('Rate Limiting', () => {
    test('should implement login rate limiting', async () => {
      const testIP = '192.168.1.100';
      const requests = [];

      // Make multiple rapid login attempts
      for (let i = 0; i < 10; i++) {
        requests.push(
          request(server)
            .post('/api/auth/login')
            .set('X-Forwarded-For', testIP)
            .send({
              email: 'nonexistent@test.com',
              password: 'wrongpassword'
            })
        );
      }

      const responses = await Promise.all(requests);

      // At least some requests should be rate limited
      const rateLimitedResponses = responses.filter(r => r.status === 429);
      expect(rateLimitedResponses.length).toBeGreaterThan(0);

      // Check rate limit response structure
      if (rateLimitedResponses.length > 0) {
        const rateLimitResponse = rateLimitedResponses[0];
        
        // JSON structure validation
        expect(rateLimitResponse.body).toHaveProperty('error');
        expect(rateLimitResponse.body.error).toContain('rate limit');

        // Rate limit headers
        expect(rateLimitResponse.headers['retry-after']).toBeDefined();
        expect(rateLimitResponse.headers['x-ratelimit-limit']).toBeDefined();
        expect(rateLimitResponse.headers['x-ratelimit-remaining']).toBeDefined();

        // Security headers should still be present
        expect(rateLimitResponse.headers['x-content-type-options']).toBe('nosniff');
      }
    });

    test('should implement API rate limiting', async () => {
      const testIP = '192.168.1.200';
      const requests = [];

      // Make many rapid API requests
      for (let i = 0; i < 150; i++) {
        requests.push(
          request(server)
            .get('/api/health')
            .set('X-Forwarded-For', testIP)
        );
      }

      const responses = await Promise.all(requests);

      // Some requests should be rate limited
      const rateLimitedResponses = responses.filter(r => r.status === 429);
      expect(rateLimitedResponses.length).toBeGreaterThan(0);

      // Check rate limit response
      if (rateLimitedResponses.length > 0) {
        const rateLimitResponse = rateLimitedResponses[0];
        expect(rateLimitResponse.body).toHaveProperty('error');
        expect(rateLimitResponse.headers['retry-after']).toBeDefined();
      }
    });

    test('should reset rate limit after window expires', async () => {
      const testIP = '192.168.1.300';

      // Make requests to trigger rate limit
      const initialRequests = [];
      for (let i = 0; i < 10; i++) {
        initialRequests.push(
          request(server)
            .post('/api/auth/login')
            .set('X-Forwarded-For', testIP)
            .send({
              email: 'test@test.com',
              password: 'wrongpassword'
            })
        );
      }

      await Promise.all(initialRequests);

      // Wait for rate limit window to reset (assuming 1 minute window)
      // In a real test, you might mock the time or use a shorter window
      await new Promise(resolve => setTimeout(resolve, 1100)); // 1.1 seconds

      // Should be able to make requests again
      const res = await request(server)
        .post('/api/auth/login')
        .set('X-Forwarded-For', testIP)
        .send({
          email: 'test@test.com',
          password: 'wrongpassword'
        });

      // Should not be rate limited (might be 401 for wrong credentials)
      expect(res.status).not.toBe(429);
    });

    test('should apply different rate limits to different endpoints', async () => {
      const testIP = '192.168.1.400';

      // Login endpoint should have stricter rate limiting
      const loginRequests = [];
      for (let i = 0; i < 8; i++) {
        loginRequests.push(
          request(server)
            .post('/api/auth/login')
            .set('X-Forwarded-For', testIP)
            .send({
              email: 'test@test.com',
              password: 'wrongpassword'
            })
        );
      }

      const loginResponses = await Promise.all(loginRequests);
      const loginRateLimited = loginResponses.filter(r => r.status === 429);

      // General API endpoints should have more lenient rate limiting
      const apiRequests = [];
      for (let i = 0; i < 50; i++) {
        apiRequests.push(
          request(server)
            .get('/api/health')
            .set('X-Forwarded-For', `192.168.1.50${i % 10}`) // Different IPs
        );
      }

      const apiResponses = await Promise.all(apiRequests);
      const apiRateLimited = apiResponses.filter(r => r.status === 429);

      // Login should be more restrictive
      expect(loginRateLimited.length).toBeGreaterThan(0);
      expect(apiRateLimited.length).toBeLessThan(loginRateLimited.length);
    });

    test('should track rate limits per IP address', async () => {
      const ip1 = '192.168.1.500';
      const ip2 = '192.168.1.501';

      // Exhaust rate limit for IP1
      const ip1Requests = [];
      for (let i = 0; i < 10; i++) {
        ip1Requests.push(
          request(server)
            .post('/api/auth/login')
            .set('X-Forwarded-For', ip1)
            .send({
              email: 'test@test.com',
              password: 'wrongpassword'
            })
        );
      }

      await Promise.all(ip1Requests);

      // IP2 should still be able to make requests
      const ip2Response = await request(server)
        .post('/api/auth/login')
        .set('X-Forwarded-For', ip2)
        .send({
          email: 'test@test.com',
          password: 'wrongpassword'
        });

      // IP2 should not be rate limited (might be 401 for wrong credentials)
      expect(ip2Response.status).not.toBe(429);

      // IP1 should be rate limited
      const ip1Response = await request(server)
        .post('/api/auth/login')
        .set('X-Forwarded-For', ip1)
        .send({
          email: 'test@test.com',
          password: 'wrongpassword'
        });

      expect(ip1Response.status).toBe(429);
    });
  });

  describe('CORS Policy', () => {
    test('should handle preflight OPTIONS requests for trusted origins', async () => {
      const res = await request(server)
        .options('/api/auth/login')
        .set('Origin', 'http://localhost:3000')
        .set('Access-Control-Request-Method', 'POST')
        .set('Access-Control-Request-Headers', 'Content-Type, Authorization')
        .expect(200);

      // CORS headers validation
      expect(res.headers['access-control-allow-origin']).toBe('http://localhost:3000');
      expect(res.headers['access-control-allow-methods']).toContain('POST');
      expect(res.headers['access-control-allow-headers']).toContain('Content-Type');
      expect(res.headers['access-control-allow-headers']).toContain('Authorization');
      expect(res.headers['access-control-allow-credentials']).toBe('true');
      expect(res.headers['access-control-max-age']).toBeDefined();

      // Security headers should still be present
      expect(res.headers['x-content-type-options']).toBe('nosniff');
    });

    test('should reject preflight requests from untrusted origins', async () => {
      const res = await request(server)
        .options('/api/auth/login')
        .set('Origin', 'https://malicious-site.com')
        .set('Access-Control-Request-Method', 'POST')
        .expect(403);

      // Should not include CORS headers for untrusted origins
      expect(res.headers['access-control-allow-origin']).toBeUndefined();
    });

    test('should allow same-origin requests without Origin header', async () => {
      const res = await request(server)
        .options('/api/auth/login')
        .set('Access-Control-Request-Method', 'POST')
        .expect(200);

      // Same-origin requests should be allowed
      expect(res.status).toBe(200);
    });

    test('should validate Origin header on actual requests', async () => {
      const res = await request(server)
        .post('/api/auth/login')
        .set('Origin', 'https://evil-site.com')
        .send({
          email: testUser.email,
          password: 'SecurityPassword123!'
        })
        .expect(403);

      // JSON structure validation for CORS error
      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toContain('Forbidden');
      expect(res.body.message).toContain('CORS policy');
    });

    test('should include CORS headers in successful responses for trusted origins', async () => {
      const res = await request(server)
        .post('/api/auth/login')
        .set('Origin', 'http://localhost:3000')
        .send({
          email: testUser.email,
          password: 'SecurityPassword123!'
        })
        .expect(200);

      expect(res.headers['access-control-allow-origin']).toBe('http://localhost:3000');
      expect(res.headers['access-control-allow-credentials']).toBe('true');
    });

    test('should handle multiple trusted origins', async () => {
      const trustedOrigins = [
        'http://localhost:3000',
        'https://localhost:3000'
      ];

      for (const origin of trustedOrigins) {
        const res = await request(server)
          .options('/api/auth/login')
          .set('Origin', origin)
          .set('Access-Control-Request-Method', 'POST')
          .expect(200);

        expect(res.headers['access-control-allow-origin']).toBe(origin);
      }
    });
  });

  describe('Request Tracking and Logging', () => {
    test('should include unique request ID in response headers', async () => {
      const res1 = await request(server)
        .get('/api/health')
        .expect(200);

      const res2 = await request(server)
        .get('/api/health')
        .expect(200);

      // Both should have request IDs
      expect(res1.headers['x-request-id']).toBeDefined();
      expect(res2.headers['x-request-id']).toBeDefined();

      // Request IDs should be unique
      expect(res1.headers['x-request-id']).not.toBe(res2.headers['x-request-id']);

      // Request IDs should be valid UUIDs or similar format
      expect(res1.headers['x-request-id']).toMatch(/^[a-f0-9-]+$/i);
      expect(res2.headers['x-request-id']).toMatch(/^[a-f0-9-]+$/i);
    });

    test('should log security events for failed login attempts', async () => {
      const initialAuditCount = await prisma.auditLog.count();

      await request(server)
        .post('/api/auth/login')
        .send({
          email: 'nonexistent@test.com',
          password: 'wrongpassword'
        })
        .expect(401);

      // Should create audit log entry
      const finalAuditCount = await prisma.auditLog.count();
      expect(finalAuditCount).toBeGreaterThan(initialAuditCount);

      // Check the audit log entry
      const auditLog = await prisma.auditLog.findFirst({
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog.action).toBe('LOGIN_FAILED');
      expect(auditLog.details).toContain('nonexistent@test.com');
    });

    test('should include client IP in security logs', async () => {
      const testIP = '192.168.1.999';

      await request(server)
        .post('/api/auth/login')
        .set('X-Forwarded-For', testIP)
        .send({
          email: 'nonexistent@test.com',
          password: 'wrongpassword'
        })
        .expect(401);

      // Check audit log includes IP
      const auditLog = await prisma.auditLog.findFirst({
        where: { action: 'LOGIN_FAILED' },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog.ipAddress).toBe(testIP);
    });

    test('should log rate limit violations', async () => {
      const testIP = '192.168.1.888';
      const initialAuditCount = await prisma.auditLog.count();

      // Trigger rate limit
      const requests = [];
      for (let i = 0; i < 10; i++) {
        requests.push(
          request(server)
            .post('/api/auth/login')
            .set('X-Forwarded-For', testIP)
            .send({
              email: 'test@test.com',
              password: 'wrongpassword'
            })
        );
      }

      await Promise.all(requests);

      // Should have logged rate limit violations
      const finalAuditCount = await prisma.auditLog.count();
      expect(finalAuditCount).toBeGreaterThan(initialAuditCount);

      // Check for rate limit audit log
      const rateLimitLog = await prisma.auditLog.findFirst({
        where: { 
          action: 'RATE_LIMIT_EXCEEDED',
          ipAddress: testIP
        },
        orderBy: { createdAt: 'desc' }
      });

      if (rateLimitLog) {
        expect(rateLimitLog.details).toContain('rate limit');
      }
    });
  });

  describe('Security Policy Compliance', () => {
    test('should not expose server information in headers', async () => {
      const res = await request(server)
        .get('/api/health')
        .expect(200);

      // Should not expose server details
      expect(res.headers['server']).toBeUndefined();
      expect(res.headers['x-powered-by']).toBeUndefined();
    });

    test('should use secure HTTP methods only', async () => {
      // Test that TRACE method is not allowed
      const res = await request(server)
        .trace('/api/health');

      expect(res.status).toBe(405); // Method Not Allowed
    });

    test('should validate Content-Type for POST requests', async () => {
      const res = await request(server)
        .post('/api/auth/login')
        .set('Content-Type', 'text/plain')
        .send('invalid content type')
        .expect(400);

      expect(res.body).toHaveProperty('error');
    });

    test('should handle malformed JSON gracefully', async () => {
      const res = await request(server)
        .post('/api/auth/login')
        .set('Content-Type', 'application/json')
        .send('{"invalid": json}')
        .expect(400);

      expect(res.body).toHaveProperty('error');
      expect(res.headers['x-content-type-options']).toBe('nosniff');
    });

    test('should limit request body size', async () => {
      const largePayload = 'x'.repeat(10 * 1024 * 1024); // 10MB

      const res = await request(server)
        .post('/api/auth/login')
        .set('Content-Type', 'application/json')
        .send(`{"email": "${largePayload}@test.com", "password": "test"}`);

      // Should reject large payloads
      expect([400, 413, 500].includes(res.status)).toBe(true);
    });

    test('should sanitize error messages', async () => {
      const res = await request(server)
        .post('/api/auth/login')
        .send({
          email: '<script>alert("xss")</script>@test.com',
          password: 'test'
        })
        .expect(401);

      // Error message should not contain script tags
      expect(res.body.error).not.toContain('<script>');
      expect(res.body.error).not.toContain('alert');
    });

    test('should enforce HTTPS in production environment', async () => {
      // This test would check if HTTPS is enforced in production
      // For now, we just verify the HSTS header is present
      const res = await request(server)
        .get('/api/health');

      expect(res.headers['strict-transport-security']).toBeDefined();
    });

    test('should include security headers on all response types', async () => {
      const endpoints = [
        { method: 'get', path: '/api/health', expectedStatus: 200 },
        { method: 'post', path: '/api/auth/login', expectedStatus: 400, body: {} },
        { method: 'get', path: '/api/nonexistent', expectedStatus: 404 }
      ];

      for (const endpoint of endpoints) {
        let req = request(server)[endpoint.method](endpoint.path);
        
        if (endpoint.body) {
          req = req.send(endpoint.body);
        }

        const res = await req;

        // Security headers should be present regardless of status
        expect(res.headers['x-content-type-options']).toBe('nosniff');
        expect(res.headers['x-frame-options']).toBeDefined();
        expect(res.headers['strict-transport-security']).toBeDefined();
      }
    });
  });
});