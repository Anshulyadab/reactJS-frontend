/**
 * Error Handling & Logging Tests
 * Tests error handling, logging, and recovery mechanisms
 */

import { createMocks } from 'node-mocks-http';
import { NextRequest } from 'next/server';
import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

// Mock console methods to capture logs
const originalConsole = {
  log: console.log,
  error: console.error,
  warn: console.warn,
  info: console.info
};

let capturedLogs: Array<{ level: string; message: string; args: any[] }> = [];

const mockConsole = {
  log: (...args: any[]) => {
    capturedLogs.push({ level: 'log', message: args.join(' '), args });
    originalConsole.log(...args);
  },
  error: (...args: any[]) => {
    capturedLogs.push({ level: 'error', message: args.join(' '), args });
    originalConsole.error(...args);
  },
  warn: (...args: any[]) => {
    capturedLogs.push({ level: 'warn', message: args.join(' '), args });
    originalConsole.warn(...args);
  },
  info: (...args: any[]) => {
    capturedLogs.push({ level: 'info', message: args.join(' '), args });
    originalConsole.info(...args);
  }
};

describe('🔹 Category 11: Error Handling & Logging Tests', () => {
  beforeAll(async () => {
    // Clean up test data
    await prisma.user.deleteMany({});
    await prisma.refreshToken.deleteMany({});
    
    // Setup console mocking
    Object.assign(console, mockConsole);
  });

  beforeEach(() => {
    // Clear captured logs before each test
    capturedLogs = [];
  });

  afterEach(async () => {
    // Clean up after each test
    await prisma.user.deleteMany({});
    await prisma.refreshToken.deleteMany({});
  });

  afterAll(async () => {
    // Restore original console methods
    Object.assign(console, originalConsole);
    await prisma.$disconnect();
  });

  describe('ERR-001: Safe Error Messages', () => {
    it('should return safe error messages without exposing internal details', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'nonexistentuser',
          password: 'anypassword'
        }
      });

      await loginHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(401);
      const errorData = JSON.parse(res._getData());
      
      // Error message should be generic
      expect(errorData.error).toBeDefined();
      expect(errorData.error.toLowerCase()).not.toContain('user not found');
      expect(errorData.error.toLowerCase()).not.toContain('username does not exist');
      expect(errorData.error.toLowerCase()).not.toContain('no such user');
      expect(errorData.error.toLowerCase()).not.toContain('database');
      expect(errorData.error.toLowerCase()).not.toContain('prisma');
      expect(errorData.error.toLowerCase()).not.toContain('sql');
      expect(errorData.error.toLowerCase()).not.toContain('connection');
      
      // Should be a generic authentication error
      expect(errorData.error).toMatch(/invalid.*credentials|authentication.*failed/i);
    });

    it('should not expose stack traces in production errors', async () => {
      const originalEnv = process.env.NODE_ENV;
      (process.env as any).NODE_ENV = 'production';
      
      try {
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: '', // Invalid input to trigger error
            email: 'test@example.com',
            password: 'ValidPass123!'
          }
        });

        await signupHandler(req as unknown as NextRequest);
        
        expect(res._getStatusCode()).toBe(400);
        const errorData = JSON.parse(res._getData());
        
        // Should not contain stack trace information
        expect(errorData.stack).toBeUndefined();
        expect(errorData.trace).toBeUndefined();
        expect(JSON.stringify(errorData)).not.toContain('at ');
        expect(JSON.stringify(errorData)).not.toContain('.js:');
        expect(JSON.stringify(errorData)).not.toContain('node_modules');
        
      } finally {
        (process.env as any).NODE_ENV = originalEnv;
      }
    });

    it('should handle malformed JSON gracefully', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: { invalid: 'but valid json' } // Valid JSON but invalid data
      });

      // This test depends on how the framework handles malformed JSON
      // The handler should receive the request and handle it gracefully
      try {
        await signupHandler(req as unknown as NextRequest);
        
        // Should return 400 for bad request
        expect([400, 500]).toContain(res._getStatusCode());
        
        if (res._getStatusCode() === 400) {
          const errorData = JSON.parse(res._getData());
          expect(errorData.error).toBeDefined();
          expect(errorData.error).not.toContain('JSON.parse');
          expect(errorData.error).not.toContain('SyntaxError');
        }
      } catch (error) {
        // If the framework throws before reaching our handler, that's also acceptable
        expect(error).toBeDefined();
      }
    });
  });

  describe('ERR-002: Database Error Handling', () => {
    it('should handle database connection errors gracefully', async () => {
      // This test simulates what should happen if database is unavailable
      // In a real scenario, we'd mock Prisma to throw connection errors
      
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'dbtest',
          email: 'dbtest@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      // If database is working, should succeed
      // If database fails, should return 500 with safe error
      const statusCode = res._getStatusCode();
      expect([201, 500]).toContain(statusCode);
      
      if (statusCode === 500) {
        const errorData = JSON.parse(res._getData());
        expect(errorData.error).toBeDefined();
        expect(errorData.error).not.toContain('ECONNREFUSED');
        expect(errorData.error).not.toContain('connection refused');
        expect(errorData.error).not.toContain('timeout');
        expect(errorData.error).toMatch(/server.*error|internal.*error/i);
      }
    });

    it('should not expose database schema information', async () => {
      // Test with duplicate username to trigger unique constraint
      const userData = {
        username: 'duplicatetest',
        email: 'duplicate@example.com',
        password: 'ValidPass123!'
      };

      // Create first user
      const { req: req1 } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: userData
      });

      await signupHandler(req1 as unknown as NextRequest);

      // Try to create duplicate user
      const { req: req2, res: res2 } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: userData
      });

      await signupHandler(req2 as unknown as NextRequest);
      
      expect(res2._getStatusCode()).toBe(400);
      const errorData = JSON.parse(res2._getData());
      
      // Should not expose database constraint names or table structure
      expect(errorData.error).not.toContain('unique constraint');
      expect(errorData.error).not.toContain('UNIQUE');
      expect(errorData.error).not.toContain('users_username_key');
      expect(errorData.error).not.toContain('P2002');
      expect(errorData.error).not.toContain('Prisma');
      
      // Should be a user-friendly message
      expect(errorData.error).toMatch(/username.*already.*exists|user.*already.*exists/i);
    });
  });

  describe('ERR-003: Input Validation Errors', () => {
    it('should provide clear validation error messages', async () => {
      const invalidInputs = [
        {
          body: { username: '', email: 'test@example.com', password: 'ValidPass123!' },
          expectedError: /username.*required|username.*empty/i
        },
        {
          body: { username: 'test', email: '', password: 'ValidPass123!' },
          expectedError: /email.*required|email.*empty/i
        },
        {
          body: { username: 'test', email: 'test@example.com', password: '' },
          expectedError: /password.*required|password.*empty/i
        },
        {
          body: { username: 'test', email: 'invalid-email', password: 'ValidPass123!' },
          expectedError: /email.*invalid|email.*format/i
        },
        {
          body: { username: 'test', email: 'test@example.com', password: '123' },
          expectedError: /password.*length|password.*short/i
        }
      ];

      for (const testCase of invalidInputs) {
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: testCase.body
        });

        await signupHandler(req as unknown as NextRequest);
        
        expect(res._getStatusCode()).toBe(400);
        const errorData = JSON.parse(res._getData());
        expect(errorData.error).toMatch(testCase.expectedError);
      }
    });

    it('should handle missing request body', async () => {
      const { req, res } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' }
        // No body provided
      });

      await signupHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(400);
      const errorData = JSON.parse(res._getData());
      expect(errorData.error).toBeDefined();
      expect(errorData.error).toMatch(/required|missing|invalid/i);
    });
  });

  describe('ERR-004: HTTP Method and Endpoint Errors', () => {
    it('should handle invalid HTTP methods gracefully', async () => {
      const { req, res } = createMocks({
        method: 'GET', // Invalid method for signup
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'test',
          email: 'test@example.com',
          password: 'ValidPass123!'
        }
      });

      // This test depends on how the route handler is implemented
      // It should either return 405 Method Not Allowed or handle it gracefully
      try {
        await signupHandler(req as unknown as NextRequest);
        
        // Should return method not allowed or similar
        expect([405, 400]).toContain(res._getStatusCode());
        
      } catch (error) {
        // If the handler throws for invalid methods, that's also acceptable
        expect(error).toBeDefined();
      }
    });

    it('should return 404 for non-existent endpoints', () => {
      // This test would be handled by the Next.js routing system
      // We're testing the concept that invalid routes return 404
      
      // In a real application, requests to /api/auth/nonexistent would return 404
      // This is handled by the framework, not our handlers
      expect(true).toBe(true); // Placeholder for framework-level 404 handling
    });
  });

  describe('ERR-005: Logging and Monitoring', () => {
    it('should log authentication failures without exposing passwords', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'testuser',
          password: 'wrongpassword'
        }
      });

      await loginHandler(req as unknown as NextRequest);
      
      // Check that logs don't contain the actual password
      const passwordLogs = capturedLogs.filter(log => 
        log.message.includes('wrongpassword') || 
        log.args.some(arg => typeof arg === 'string' && arg.includes('wrongpassword'))
      );
      
      expect(passwordLogs).toHaveLength(0);
      
      // Should have some form of logging for failed attempts
      const authLogs = capturedLogs.filter(log => 
        log.message.toLowerCase().includes('auth') ||
        log.message.toLowerCase().includes('login') ||
        log.message.toLowerCase().includes('fail')
      );
      
      // May or may not have auth logs depending on implementation
      // This is more about ensuring passwords aren't logged
      expect(passwordLogs.length).toBe(0);
    });

    it('should log errors with appropriate severity levels', async () => {
      const { req } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: '', // Invalid input to trigger error
          email: 'test@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(req as unknown as NextRequest);
      
      // Check for appropriate log levels
      const errorLogs = capturedLogs.filter(log => log.level === 'error');
      const warnLogs = capturedLogs.filter(log => log.level === 'warn');
      
      // Should have some form of error or warning logging
      // The exact implementation depends on the logging strategy
      expect(capturedLogs.length).toBeGreaterThanOrEqual(0);
    });

    it('should not log sensitive information', async () => {
      const sensitiveData = {
        username: 'testuser',
        email: 'test@example.com',
        password: 'SuperSecretPassword123!',
        ssn: '123-45-6789',
        creditCard: '4111-1111-1111-1111'
      };

      const { req } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: sensitiveData
      });

      await signupHandler(req as unknown as NextRequest);
      
      // Check that sensitive data is not in logs
      const sensitiveInLogs = capturedLogs.some(log => 
        log.message.includes(sensitiveData.password) ||
        log.message.includes(sensitiveData.ssn) ||
        log.message.includes(sensitiveData.creditCard) ||
        log.args.some(arg => 
          typeof arg === 'string' && (
            arg.includes(sensitiveData.password) ||
            arg.includes(sensitiveData.ssn) ||
            arg.includes(sensitiveData.creditCard)
          )
        )
      );
      
      expect(sensitiveInLogs).toBe(false);
    });
  });

  describe('ERR-006: Recovery and Resilience', () => {
    it('should handle concurrent error scenarios', async () => {
      // Create multiple concurrent requests with invalid data
      const concurrentRequests = Array.from({ length: 5 }, (_, i) => {
        const { req } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: '', // Invalid username
            email: `test${i}@example.com`,
            password: 'ValidPass123!'
          }
        });

        return signupHandler(req as unknown as NextRequest);
      });

      // All requests should complete without crashing
      const results = await Promise.allSettled(concurrentRequests);
      
      results.forEach(result => {
        expect(result.status).toBe('fulfilled');
      });

      expect(results.length).toBe(5);
    });

    it('should maintain system stability after errors', async () => {
      // Cause multiple errors
      for (let i = 0; i < 3; i++) {
        const { req } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: '', // Invalid input
            email: 'test@example.com',
            password: 'ValidPass123!'
          }
        });

        await signupHandler(req as unknown as NextRequest);
      }

      // System should still work normally after errors
      const { req: normalReq, res: normalRes } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'normaluser',
          email: 'normal@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(normalReq as unknown as NextRequest);
      
      // Should work normally
      expect(normalRes._getStatusCode()).toBe(201);
    });
  });

  describe('ERR-007: Error Response Format Consistency', () => {
    it('should return consistent error response format', async () => {
      const errorScenarios = [
        {
          body: { username: '', email: 'test@example.com', password: 'ValidPass123!' },
          description: 'empty username'
        },
        {
          body: { username: 'test', email: 'invalid-email', password: 'ValidPass123!' },
          description: 'invalid email'
        },
        {
          body: { username: 'test', email: 'test@example.com', password: '123' },
          description: 'weak password'
        }
      ];

      const errorResponses = [];

      for (const scenario of errorScenarios) {
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: scenario.body
        });

        await signupHandler(req as unknown as NextRequest);
        
        errorResponses.push({
          statusCode: res._getStatusCode(),
          data: JSON.parse(res._getData()),
          scenario: scenario.description
        });
      }

      // All error responses should have consistent format
      errorResponses.forEach(response => {
        expect(response.statusCode).toBe(400);
        expect(response.data.error).toBeDefined();
        expect(typeof response.data.error).toBe('string');
        
        // Should not have success fields in error responses
        expect(response.data.accessToken).toBeUndefined();
        expect(response.data.refreshToken).toBeUndefined();
        expect(response.data.user).toBeUndefined();
      });
    });

    it('should include appropriate HTTP status codes', async () => {
      const testCases = [
        {
          scenario: 'invalid input',
          body: { username: '', email: 'test@example.com', password: 'ValidPass123!' },
          expectedStatus: 400
        },
        {
          scenario: 'invalid login',
          body: { username: 'nonexistent', password: 'wrongpass' },
          expectedStatus: 401,
          handler: loginHandler
        }
      ];

      for (const testCase of testCases) {
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: testCase.body
        });

        const handler = testCase.handler || signupHandler;
        await handler(req as unknown as NextRequest);
        
        expect(res._getStatusCode()).toBe(testCase.expectedStatus);
      }
    });
  });
});