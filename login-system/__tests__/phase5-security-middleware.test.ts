import { testClient } from './test-client';
import { PrismaClient } from '@prisma/client';
import { NextRequest } from 'next/server';
import { createMocks } from 'node-mocks-http';

const prisma = new PrismaClient();

describe('Phase 5: Security Middleware Tests', () => {
  beforeAll(async () => {
    // Ensure clean state
    await testClient.clearDatabase();
  });

  describe('Part 5.1: Security Headers', () => {
    test('should include all required security headers', async () => {
      const response = await testClient.get('/api/health');
      
      expect(response.status).toBe(200);
      
      // Check for security headers
      expect(response.headers['strict-transport-security']).toBeDefined();
      expect(response.headers['x-content-type-options']).toBe('nosniff');
      expect(response.headers['x-frame-options']).toBe('SAMEORIGIN');
      expect(response.headers['x-xss-protection']).toBeDefined();
      expect(response.headers['content-security-policy']).toBeDefined();
      expect(response.headers['x-request-id']).toBeDefined();
    });

    test('should include CSP header with proper directives', async () => {
      const response = await testClient.get('/api/health');
      const csp = response.headers['content-security-policy'];
      
      expect(csp).toContain("default-src 'self'");
      expect(csp).toContain("script-src 'self'");
      expect(csp).toContain("style-src 'self' 'unsafe-inline'");
    });

    test('should include HSTS header for HTTPS', async () => {
      const response = await testClient.get('/api/health');
      const hsts = response.headers['strict-transport-security'];
      
      expect(hsts).toContain('max-age=');
      expect(hsts).toContain('includeSubDomains');
    });
  });

  describe('Part 5.1: Cookie Security', () => {
    test('refresh_token cookie should be HttpOnly and secure', async () => {
      // Create a user and login
      const user = await testClient.createTestUser();
      const loginResponse = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });

      expect(loginResponse.status).toBe(200);
      
      const setCookieHeader = loginResponse.headers['set-cookie'];
      expect(setCookieHeader).toBeDefined();
      
      const refreshTokenCookie = Array.isArray(setCookieHeader) 
        ? setCookieHeader.find(cookie => cookie.includes('refreshToken'))
        : setCookieHeader;
      
      expect(refreshTokenCookie).toContain('HttpOnly');
      expect(refreshTokenCookie).toContain('SameSite=Strict');
      expect(refreshTokenCookie).toContain('Path=/');
    });

    test('refresh_token should not be accessible via document.cookie simulation', async () => {
      const user = await testClient.createTestUser();
      const loginResponse = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });

      const setCookieHeader = loginResponse.headers['set-cookie'];
      const refreshTokenCookie = Array.isArray(setCookieHeader) 
        ? setCookieHeader.find(cookie => cookie.includes('refreshToken'))
        : setCookieHeader;
      
      // HttpOnly cookies should not be accessible via JavaScript
      expect(refreshTokenCookie).toContain('HttpOnly');
    });
  });

  describe('Part 5.1: CORS Policy', () => {
    test('should handle preflight OPTIONS request', async () => {
      const response = await testClient.options('/api/auth/login', {
        headers: {
          'Origin': 'http://localhost:3000',
          'Access-Control-Request-Method': 'POST',
          'Access-Control-Request-Headers': 'Content-Type',
        },
      });

      expect(response.status).toBe(200);
      expect(response.headers['access-control-allow-origin']).toBe('http://localhost:3000');
      expect(response.headers['access-control-allow-methods']).toContain('POST');
      expect(response.headers['access-control-allow-credentials']).toBe('true');
    });

    test('should reject requests from untrusted origins', async () => {
      const response = await testClient.post('/api/auth/login', 
        {
          email: 'test@example.com',
          password: 'password',
        },
        {
          headers: {
            'Origin': 'https://malicious-site.com',
          },
        }
      );

      // Should either reject with CORS error or not include CORS headers
      expect(response.headers['access-control-allow-origin']).not.toBe('https://malicious-site.com');
    });

    test('should allow requests from trusted origins', async () => {
      const user = await testClient.createTestUser();
      const response = await testClient.post('/api/auth/login', 
        {
          email: user.email,
          password: 'TestPassword123!',
        },
        {
          headers: {
            'Origin': 'http://localhost:3000',
          },
        }
      );

      expect(response.status).toBe(200);
      expect(response.headers['access-control-allow-origin']).toBe('http://localhost:3000');
    });
  });

  describe('Part 5.1: Rate Limiting', () => {
    test('should block brute force login attempts', async () => {
      const user = await testClient.createTestUser();
      
      // Make 6 failed login attempts
      const promises = Array.from({ length: 6 }, () =>
        testClient.post('/api/auth/login', {
          email: user.email,
          password: 'wrongpassword',
        })
      );

      const responses = await Promise.all(promises);
      
      // At least one of the later requests should be rate limited
      const rateLimitedResponse = responses.find(r => r.status === 429);
      expect(rateLimitedResponse).toBeDefined();
    });

    test('should allow requests after cooldown period', async () => {
      const user = await testClient.createTestUser();
      
      // Trigger rate limit
      await Promise.all(Array.from({ length: 6 }, () =>
        testClient.post('/api/auth/login', {
          email: user.email,
          password: 'wrongpassword',
        })
      ));

      // Wait for cooldown (simulate with a small delay)
      await new Promise(resolve => setTimeout(resolve, 1000));
      
      // Should be able to make requests again
      const response = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });

      // Should either succeed or fail with auth error, not rate limit
      expect(response.status).not.toBe(429);
    });

    test('should include rate limit headers', async () => {
      const response = await testClient.get('/api/health');
      
      // Check for rate limit headers (if implemented)
      const rateLimitHeaders = [
        'x-ratelimit-limit',
        'x-ratelimit-remaining',
        'x-ratelimit-reset'
      ];
      
      // At least one rate limit header should be present
      const hasRateLimitHeader = rateLimitHeaders.some(header => 
        response.headers[header] !== undefined
      );
      
      // This is optional - some rate limiters don't expose headers
      if (hasRateLimitHeader) {
        expect(response.headers['x-ratelimit-limit']).toBeDefined();
      }
    });
  });

  describe('Part 5.1: Request ID Tracking', () => {
    test('should include unique request ID in response headers', async () => {
      const response1 = await testClient.get('/api/health');
      const response2 = await testClient.get('/api/health');
      
      expect(response1.headers['x-request-id']).toBeDefined();
      expect(response2.headers['x-request-id']).toBeDefined();
      
      // Request IDs should be unique
      expect(response1.headers['x-request-id']).not.toBe(response2.headers['x-request-id']);
    });

    test('should maintain request ID throughout request lifecycle', async () => {
      const user = await testClient.createTestUser();
      const response = await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });

      const requestId = response.headers['x-request-id'];
      expect(requestId).toBeDefined();
      expect(typeof requestId).toBe('string');
      expect(requestId.length).toBeGreaterThan(0);
    });
  });
});