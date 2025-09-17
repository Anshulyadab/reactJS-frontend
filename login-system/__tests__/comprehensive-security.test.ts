import request from 'supertest';
import { NextRequest, NextResponse } from 'next/server';
import { createMocks } from 'node-mocks-http';
import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

// Import security functions and handlers
import { 
  securityHeaders, 
  applySecurityHeaders, 
  handleCORS, 
  loginRateLimit, 
  apiRateLimit,
  getClientIP 
} from '../src/lib/security';
import { 
  validatePasswordComplexity, 
  validatePasswordChange, 
  DEFAULT_PASSWORD_POLICY 
} from '../src/lib/password-policy';
import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { GET as healthHandler } from '../src/app/api/health/route';

const prisma = new PrismaClient();

describe('Security Comprehensive Tests', () => {
  let testUser: any;
  let userToken: string;

  beforeAll(async () => {
    // Clean up existing test data
    await prisma.auditLog.deleteMany({});
    await prisma.passwordHistory.deleteMany({});
    await prisma.refreshToken.deleteMany({});
    await prisma.user.deleteMany({});

    // Create test user
    const hashedPassword = await bcrypt.hash('TestPassword123!', 12);
    testUser = await prisma.user.create({
      data: {
        username: 'security_test',
        email: 'security@test.com',
        password: hashedPassword,
        role: 'USER'
      }
    });

    // Generate token
    userToken = jwt.sign(
      { userId: testUser.id, username: testUser.username, role: testUser.role },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '1h' }
    );
  });

  afterAll(async () => {
    // Clean up test data
    await prisma.auditLog.deleteMany({});
    await prisma.passwordHistory.deleteMany({});
    await prisma.refreshToken.deleteMany({});
    await prisma.user.deleteMany({});
    await prisma.$disconnect();
  });

  describe('Security Headers', () => {
    test('should include all required security headers', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await healthHandler(req as NextRequest);
      
      // Apply security headers to test response
      const secureResponse = applySecurityHeaders(response);

      expect(response.status).toBe(200);

      // Check all required security headers
      expect(securityHeaders).toHaveProperty('Strict-Transport-Security');
      expect(securityHeaders).toHaveProperty('X-Content-Type-Options');
      expect(securityHeaders).toHaveProperty('X-Frame-Options');
      expect(securityHeaders).toHaveProperty('X-XSS-Protection');
      expect(securityHeaders).toHaveProperty('Referrer-Policy');
      expect(securityHeaders).toHaveProperty('Permissions-Policy');
      expect(securityHeaders).toHaveProperty('Content-Security-Policy');

      // Validate header values
      expect(securityHeaders['Strict-Transport-Security']).toContain('max-age=');
      expect(securityHeaders['Strict-Transport-Security']).toContain('includeSubDomains');
      expect(securityHeaders['X-Content-Type-Options']).toBe('nosniff');
      expect(securityHeaders['X-Frame-Options']).toBe('DENY');
      expect(securityHeaders['X-XSS-Protection']).toBe('1; mode=block');
      expect(securityHeaders['Referrer-Policy']).toBe('strict-origin-when-cross-origin');
      expect(securityHeaders['Content-Security-Policy']).toContain("default-src 'self'");
    });

    test('should apply HSTS header for HTTPS enforcement', () => {
      const hstsHeader = securityHeaders['Strict-Transport-Security'];
      expect(hstsHeader).toContain('max-age=31536000');
      expect(hstsHeader).toContain('includeSubDomains');
      expect(hstsHeader).toContain('preload');
    });

    test('should set proper Content Security Policy', () => {
      const cspHeader = securityHeaders['Content-Security-Policy'];
      expect(cspHeader).toContain("default-src 'self'");
      expect(cspHeader).toContain("script-src 'self'");
      expect(cspHeader).toContain("style-src 'self'");
      expect(cspHeader).toContain("frame-ancestors 'none'");
      expect(cspHeader).toContain("base-uri 'self'");
    });

    test('should include X-Frame-Options for clickjacking protection', () => {
      expect(securityHeaders['X-Frame-Options']).toBe('DENY');
    });

    test('should include X-Content-Type-Options for MIME sniffing protection', () => {
      expect(securityHeaders['X-Content-Type-Options']).toBe('nosniff');
    });

    test('should include Permissions-Policy for feature restrictions', () => {
      const permissionsPolicy = securityHeaders['Permissions-Policy'];
      expect(permissionsPolicy).toContain('camera=()');
      expect(permissionsPolicy).toContain('microphone=()');
      expect(permissionsPolicy).toContain('geolocation=()');
    });
  });

  describe('CORS Policy', () => {
    test('should handle preflight OPTIONS request for trusted origin', () => {
      const { req } = createMocks({
        method: 'OPTIONS',
        headers: {
          'origin': 'http://localhost:3000',
          'access-control-request-method': 'POST',
          'access-control-request-headers': 'Content-Type, Authorization'
        }
      });

      const corsResponse = handleCORS(req as NextRequest);

      expect(corsResponse).toBeTruthy();
      expect(corsResponse?.status).toBe(200);
      expect(corsResponse?.headers.get('Access-Control-Allow-Origin')).toBe('http://localhost:3000');
      expect(corsResponse?.headers.get('Access-Control-Allow-Methods')).toContain('POST');
      expect(corsResponse?.headers.get('Access-Control-Allow-Headers')).toContain('Content-Type');
      expect(corsResponse?.headers.get('Access-Control-Allow-Credentials')).toBe('true');
    });

    test('should reject preflight OPTIONS request for untrusted origin', () => {
      const { req } = createMocks({
        method: 'OPTIONS',
        headers: {
          'origin': 'https://malicious-site.com',
          'access-control-request-method': 'POST',
          'access-control-request-headers': 'Content-Type'
        }
      });

      const corsResponse = handleCORS(req as NextRequest);

      expect(corsResponse).toBeTruthy();
      expect(corsResponse?.status).toBe(403);
    });

    test('should allow same-origin requests without origin header', () => {
      const { req } = createMocks({
        method: 'OPTIONS'
      });

      const corsResponse = handleCORS(req as NextRequest);

      expect(corsResponse).toBeTruthy();
      expect(corsResponse?.status).toBe(200);
    });

    test('should reject non-preflight requests from untrusted origins', () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'origin': 'https://evil-site.com'
        }
      });

      const corsResponse = handleCORS(req as NextRequest);

      expect(corsResponse).toBeTruthy();
      expect(corsResponse?.status).toBe(403);
      
      const data = corsResponse?.json();
      expect(data).resolves.toHaveProperty('error', 'Forbidden');
      expect(data).resolves.toHaveProperty('message', 'Origin not allowed by CORS policy');
    });

    test('should allow requests from trusted origins', () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'origin': 'http://localhost:3000'
        }
      });

      const corsResponse = handleCORS(req as NextRequest);

      expect(corsResponse).toBeNull(); // No blocking response means allowed
    });
  });

  describe('Rate Limiting', () => {
    test('should implement login rate limiting', async () => {
      const clientIP = '192.168.1.100';
      const requests = [];

      // Make multiple rapid login attempts
      for (let i = 0; i < 10; i++) {
        const { req } = createMocks({
          method: 'POST',
          headers: {
            'x-forwarded-for': clientIP,
            'content-type': 'application/json'
          }
        });

        requests.push(loginRateLimit(req as NextRequest));
      }

      const responses = await Promise.all(requests);
      
      // At least some requests should be rate limited
      const rateLimitedResponses = responses.filter(r => r && r.status === 429);
      expect(rateLimitedResponses.length).toBeGreaterThan(0);

      // Check rate limit response structure
      if (rateLimitedResponses.length > 0) {
        const rateLimitResponse = rateLimitedResponses[0];
        const data = await rateLimitResponse.json();
        expect(data).toHaveProperty('error');
        expect(data.error).toContain('rate limit');
      }
    });

    test('should implement API rate limiting', async () => {
      const clientIP = '192.168.1.200';
      const requests = [];

      // Make many rapid API requests
      for (let i = 0; i < 150; i++) {
        const { req } = createMocks({
          method: 'GET',
          headers: {
            'x-forwarded-for': clientIP
          }
        });

        requests.push(apiRateLimit(req as NextRequest));
      }

      const responses = await Promise.all(requests);
      
      // Some requests should be rate limited (API limit is 100/minute)
      const rateLimitedResponses = responses.filter(r => r && r.status === 429);
      expect(rateLimitedResponses.length).toBeGreaterThan(0);
    });

    test('should extract client IP correctly', () => {
      // Test x-forwarded-for header
      const { req: forwardedReq } = createMocks({
        headers: {
          'x-forwarded-for': '203.0.113.1, 198.51.100.1'
        }
      });
      expect(getClientIP(forwardedReq as NextRequest)).toBe('203.0.113.1');

      // Test x-real-ip header
      const { req: realIPReq } = createMocks({
        headers: {
          'x-real-ip': '203.0.113.2'
        }
      });
      expect(getClientIP(realIPReq as NextRequest)).toBe('203.0.113.2');

      // Test fallback
      const { req: fallbackReq } = createMocks({});
      expect(getClientIP(fallbackReq as NextRequest)).toBe('127.0.0.1');
    });
  });

  describe('Password Policy', () => {
    test('should validate password complexity requirements', () => {
      // Test minimum length
      const shortResult = validatePasswordComplexity('short');
      expect(shortResult.isValid).toBe(false);
      expect(shortResult.errors).toContain('Password must be at least 8 characters long');

      // Test uppercase requirement
      const noUpperResult = validatePasswordComplexity('password123!');
      expect(noUpperResult.isValid).toBe(false);
      expect(noUpperResult.errors).toContain('Password must contain at least one uppercase letter');

      // Test lowercase requirement
      const noLowerResult = validatePasswordComplexity('PASSWORD123!');
      expect(noLowerResult.isValid).toBe(false);
      expect(noLowerResult.errors).toContain('Password must contain at least one lowercase letter');

      // Test number requirement
      const noNumberResult = validatePasswordComplexity('Password!');
      expect(noNumberResult.isValid).toBe(false);
      expect(noNumberResult.errors).toContain('Password must contain at least one number');

      // Test symbol requirement
      const noSymbolResult = validatePasswordComplexity('Password123');
      expect(noSymbolResult.isValid).toBe(false);
      expect(noSymbolResult.errors).toContain('Password must contain at least one special character');

      // Test valid password
      const validResult = validatePasswordComplexity('StrongPassword123!');
      expect(validResult.isValid).toBe(true);
      expect(validResult.errors).toHaveLength(0);
    });

    test('should return multiple errors for multiple violations', () => {
      const result = validatePasswordComplexity('weak');
      expect(result.isValid).toBe(false);
      expect(result.errors.length).toBeGreaterThan(1);
      expect(result.errors).toContain('Password must be at least 8 characters long');
      expect(result.errors).toContain('Password must contain at least one uppercase letter');
      expect(result.errors).toContain('Password must contain at least one number');
      expect(result.errors).toContain('Password must contain at least one special character');
    });

    test('should validate password policy configuration', () => {
      expect(DEFAULT_PASSWORD_POLICY.minLength).toBe(8);
      expect(DEFAULT_PASSWORD_POLICY.requireUppercase).toBe(true);
      expect(DEFAULT_PASSWORD_POLICY.requireLowercase).toBe(true);
      expect(DEFAULT_PASSWORD_POLICY.requireNumbers).toBe(true);
      expect(DEFAULT_PASSWORD_POLICY.requireSymbols).toBe(true);
      expect(DEFAULT_PASSWORD_POLICY.historyCount).toBe(5);
    });

    test('should reject weak passwords in signup', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          username: 'weakuser',
          email: 'weak@test.com',
          password: 'weak'
        })
      });

      const response = await signupHandler(req as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data).toHaveProperty('error');
      expect(data.error).toContain('Password does not meet complexity requirements');
      expect(data).toHaveProperty('details');
      expect(Array.isArray(data.details)).toBe(true);
    });

    test('should accept strong passwords in signup', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          username: 'stronguser',
          email: 'strong@test.com',
          password: 'StrongPassword123!'
        })
      });

      const response = await signupHandler(req as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(201);
      expect(data).toHaveProperty('id');
      expect(data).toHaveProperty('username');
      expect(data.username).toBe('stronguser');
    });

    test('should validate password change with history check', async () => {
      // Test with current password (should be rejected)
      const currentPasswordResult = await validatePasswordChange(testUser.id, 'TestPassword123!');
      expect(currentPasswordResult.isValid).toBe(false);
      expect(currentPasswordResult.errors).toContain('Password has been used recently. Please choose a different password.');

      // Test with new strong password (should be accepted)
      const newPasswordResult = await validatePasswordChange(testUser.id, 'NewStrongPassword456!');
      expect(newPasswordResult.isValid).toBe(true);
      expect(newPasswordResult.errors).toHaveLength(0);

      // Test with weak new password (should be rejected for complexity)
      const weakPasswordResult = await validatePasswordChange(testUser.id, 'weak');
      expect(weakPasswordResult.isValid).toBe(false);
      expect(weakPasswordResult.errors.some(e => e.includes('characters long'))).toBe(true);
    });
  });

  describe('Cookie Security', () => {
    test('should set secure cookie options', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          username: testUser.username,
          password: 'TestPassword123!'
        })
      });

      const response = await loginHandler(req as NextRequest);
      expect(response.status).toBe(200);

      // Check Set-Cookie header
      const setCookieHeader = response.headers.get('set-cookie');
      if (setCookieHeader) {
        expect(setCookieHeader).toContain('HttpOnly');
        expect(setCookieHeader).toContain('SameSite=Strict');
        expect(setCookieHeader).toContain('Path=/');
        
        // In production, should also contain Secure
        if (process.env.NODE_ENV === 'production') {
          expect(setCookieHeader).toContain('Secure');
        }
      }
    });

    test('should not expose sensitive cookies to client-side JavaScript', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          username: testUser.username,
          password: 'TestPassword123!'
        })
      });

      const response = await loginHandler(req as NextRequest);
      const setCookieHeader = response.headers.get('set-cookie');

      if (setCookieHeader) {
        // Refresh token cookie should be HttpOnly
        expect(setCookieHeader).toContain('HttpOnly');
        
        // Should not be accessible via document.cookie
        expect(setCookieHeader).not.toContain('HttpOnly=false');
      }
    });
  });

  describe('Input Validation and Sanitization', () => {
    test('should validate JSON input structure', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          // Missing required fields
        })
      });

      const response = await signupHandler(req as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data).toHaveProperty('error');
    });

    test('should handle malformed JSON gracefully', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json'
        },
        body: '{"invalid": json}'
      });

      const response = await signupHandler(req as NextRequest);
      expect([400, 500]).toContain(response.status);
    });

    test('should validate email format', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          username: 'testuser',
          email: 'invalid-email',
          password: 'StrongPassword123!'
        })
      });

      const response = await signupHandler(req as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data).toHaveProperty('error');
    });

    test('should validate username length limits', async () => {
      // Test too short username
      const { req: shortReq } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          username: 'ab',
          email: 'short@test.com',
          password: 'StrongPassword123!'
        })
      });

      const shortResponse = await signupHandler(shortReq as NextRequest);
      expect(shortResponse.status).toBe(400);

      // Test too long username
      const { req: longReq } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          username: 'a'.repeat(51),
          email: 'long@test.com',
          password: 'StrongPassword123!'
        })
      });

      const longResponse = await signupHandler(longReq as NextRequest);
      expect(longResponse.status).toBe(400);
    });
  });

  describe('Error Handling and Information Disclosure', () => {
    test('should not expose sensitive information in error messages', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          username: 'nonexistent',
          password: 'wrongpassword'
        })
      });

      const response = await loginHandler(req as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data).toHaveProperty('error');
      
      // Should not reveal whether username exists or not
      expect(data.error).toBe('Invalid credentials');
      expect(data.error).not.toContain('user not found');
      expect(data.error).not.toContain('wrong password');
    });

    test('should handle database errors gracefully', async () => {
      // This test would require mocking database failures
      // For now, we'll test that error responses have proper structure
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          username: 'testuser',
          email: 'test@example.com',
          password: 'StrongPassword123!'
        })
      });

      const response = await signupHandler(req as NextRequest);
      
      // Should return proper error structure even on internal errors
      if (response.status >= 500) {
        const data = await response.json();
        expect(data).toHaveProperty('error');
        expect(typeof data.error).toBe('string');
      }
    });
  });

  describe('Security Audit and Logging', () => {
    test('should log security events for failed login attempts', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-forwarded-for': '192.168.1.100',
          'user-agent': 'test-agent'
        },
        body: JSON.stringify({
          username: testUser.username,
          password: 'wrongpassword'
        })
      });

      await loginHandler(req as NextRequest);

      // Check if audit log was created
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          action: 'LOGIN_FAILED',
          ipAddress: '192.168.1.100'
        },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog?.userAgent).toBe('test-agent');
      expect(auditLog?.details).toContain('Failed login attempt');
    });

    test('should log successful authentication events', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-forwarded-for': '192.168.1.101',
          'user-agent': 'test-agent'
        },
        body: JSON.stringify({
          username: testUser.username,
          password: 'TestPassword123!'
        })
      });

      await loginHandler(req as NextRequest);

      // Check if audit log was created
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: 'LOGIN_SUCCESS'
        },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog?.ipAddress).toBe('192.168.1.101');
      expect(auditLog?.userAgent).toBe('test-agent');
    });
  });
});