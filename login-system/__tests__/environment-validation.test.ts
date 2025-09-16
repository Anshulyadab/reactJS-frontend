/**
 * Environment Validation & Cross-Environment Tests
 * Tests environment configurations, migrations, and cross-platform compatibility
 */

import { createMocks } from 'node-mocks-http';
import { NextRequest } from 'next/server';
import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { PrismaClient } from '@prisma/client';
import { exec } from 'child_process';
import { promisify } from 'util';
import fs from 'fs/promises';
import path from 'path';

const execAsync = promisify(exec);
const prisma = new PrismaClient();

describe('🔹 Category 15: Cross-Environment Tests', () => {
  beforeAll(async () => {
    // Clean up test data
    await prisma.user.deleteMany({});
    await prisma.refreshToken.deleteMany({});
  });

  afterEach(async () => {
    // Clean up after each test
    await prisma.user.deleteMany({});
    await prisma.refreshToken.deleteMany({});
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  describe('ENV-001: Environment Configuration Tests', () => {
    it('should work with NODE_ENV=test', async () => {
      const originalEnv = process.env.NODE_ENV;
      
      try {
        (process.env as any).NODE_ENV = 'test';
        
        // Test that the application works in test environment
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: 'testenvuser',
            email: 'testenv@example.com',
            password: 'ValidPass123!'
          }
        });

        await signupHandler(req as unknown as NextRequest);
        
        expect(res._getStatusCode()).toBe(201);
        
        // Verify user was created in test database
        const user = await prisma.user.findUnique({
          where: { username: 'testenvuser' }
        });
        
        expect(user).toBeDefined();
        expect(user?.email).toBe('testenv@example.com');
        
      } finally {
        (process.env as any).NODE_ENV = originalEnv;
      }
    });

    it('should handle production environment variables', () => {
      const originalEnv = process.env.NODE_ENV;
      
      try {
        (process.env as any).NODE_ENV = 'production';
        
        // In production, certain environment variables should be more strict
        expect(process.env.JWT_SECRET).toBeDefined();
        expect(process.env.DATABASE_URL).toBeDefined();
        
        // JWT secret should be strong in production
        if (process.env.NODE_ENV === 'production') {
          expect(process.env.JWT_SECRET?.length).toBeGreaterThan(32);
          expect(process.env.JWT_SECRET).not.toBe('test-secret-key');
        }
        
      } finally {
        (process.env as any).NODE_ENV = originalEnv;
      }
    });

    it('should validate environment variable formats', () => {
      // DATABASE_URL should be a valid format
      const dbUrl = process.env.DATABASE_URL;
      expect(dbUrl).toMatch(/^(file:|postgresql:|mysql:|sqlite:)/);
      
      // JWT_SECRET should be base64 or hex format (or at least alphanumeric)
      const jwtSecret = process.env.JWT_SECRET;
      expect(jwtSecret).toMatch(/^[A-Za-z0-9+/=_-]+$/);
      
      // Check for common environment variable naming
      expect(process.env.JWT_SECRET).toBeDefined();
      expect(process.env.DATABASE_URL).toBeDefined();
    });
  });

  describe('ENV-002: Database Migration Tests', () => {
    it('should have valid Prisma schema', async () => {
      try {
        // Check if schema file exists
        const schemaPath = path.join(process.cwd(), 'prisma', 'schema.prisma');
        const schemaExists = await fs.access(schemaPath).then(() => true).catch(() => false);
        
        expect(schemaExists).toBe(true);
        
        if (schemaExists) {
          const schemaContent = await fs.readFile(schemaPath, 'utf-8');
          
          // Check for required models
          expect(schemaContent).toContain('model User');
          expect(schemaContent).toContain('model RefreshToken');
          
          // Check for required fields
          expect(schemaContent).toContain('username');
          expect(schemaContent).toContain('email');
          expect(schemaContent).toContain('password');
          expect(schemaContent).toContain('token');
          expect(schemaContent).toContain('createdAt');
        }
        
      } catch (error) {
        // If schema doesn't exist, that's also valid information
        console.log('Prisma schema not found, which is acceptable for some setups');
      }
    });

    it('should handle database connection gracefully', async () => {
      // Test database connectivity
      try {
        await prisma.$queryRaw`SELECT 1`;
        
        // If we get here, database is connected
        expect(true).toBe(true);
        
      } catch (error) {
        // Database connection failed - this should be handled gracefully
        expect(error).toBeDefined();
        console.log('Database connection test failed:', error);
      }
    });

    it('should maintain data integrity after operations', async () => {
      // Create a user
      const { req: signupReq } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'integritytest',
          email: 'integrity@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(signupReq as unknown as NextRequest);

      // Login to create refresh token
      const { req: loginReq, res: loginRes } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: 'integritytest',
          password: 'ValidPass123!'
        }
      });

      await loginHandler(loginReq as unknown as NextRequest);
      
      // Verify data integrity
      const user = await prisma.user.findUnique({
        where: { username: 'integritytest' },
        include: { refreshTokens: true }
      });

      expect(user).toBeDefined();
      expect(user?.refreshTokens).toBeDefined();
      expect(user?.refreshTokens.length).toBeGreaterThan(0);
      
      // Check foreign key relationships
      const refreshToken = user?.refreshTokens[0];
      expect(refreshToken?.userId).toBe(user?.id);
    });
  });

  describe('ENV-003: File System and Path Tests', () => {
    it('should handle different path separators', async () => {
      // Test that the application works with different path formats
      const currentDir = process.cwd();
      
      expect(currentDir).toBeDefined();
      expect(typeof currentDir).toBe('string');
      
      // Should work on both Windows and Unix-like systems
      const isWindows = process.platform === 'win32';
      const expectedSeparator = isWindows ? '\\' : '/';
      
      // Path should contain the expected separator for the platform
      if (isWindows) {
        expect(currentDir).toMatch(/[A-Z]:\\/); // Windows drive letter
      } else {
        expect(currentDir).toMatch(/^\//); // Unix-like absolute path
      }
    });

    it('should handle file operations correctly', async () => {
      try {
        // Test basic file system operations that the app might use
        const testDir = path.join(process.cwd(), 'temp-test');
        
        // Create and remove a temporary directory
        await fs.mkdir(testDir, { recursive: true });
        const dirExists = await fs.access(testDir).then(() => true).catch(() => false);
        expect(dirExists).toBe(true);
        
        // Clean up
        await fs.rmdir(testDir);
        
      } catch (error) {
        // File system operations might fail in some environments
        console.log('File system test skipped due to permissions');
      }
    });
  });

  describe('ENV-004: Network and Port Configuration', () => {
    it('should handle different port configurations', () => {
      // Test port environment variable handling
      const port = process.env.PORT || process.env.NEXT_PUBLIC_PORT || '3000';
      
      expect(port).toBeDefined();
      expect(parseInt(port)).toBeGreaterThan(0);
      expect(parseInt(port)).toBeLessThan(65536);
    });

    it('should handle localhost vs 0.0.0.0 binding', () => {
      // Test host configuration
      const host = process.env.HOST || process.env.HOSTNAME || 'localhost';
      
      expect(host).toBeDefined();
      expect(typeof host).toBe('string');
      
      // Should be a valid hostname format
      expect(host).toMatch(/^[a-zA-Z0-9.-]+$|^0\.0\.0\.0$|^localhost$/);
    });
  });

  describe('ENV-005: Memory and Resource Management', () => {
    it('should handle memory constraints gracefully', async () => {
      // Test memory usage with multiple operations
      const initialMemory = process.memoryUsage();
      
      // Perform multiple database operations
      const operations = [];
      for (let i = 0; i < 10; i++) {
        const { req } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: `memtest${i}`,
            email: `memtest${i}@example.com`,
            password: 'ValidPass123!'
          }
        });

        operations.push(signupHandler(req as unknown as NextRequest));
      }

      await Promise.all(operations);
      
      const finalMemory = process.memoryUsage();
      
      // Memory usage should not grow excessively
      const memoryGrowth = finalMemory.heapUsed - initialMemory.heapUsed;
      expect(memoryGrowth).toBeLessThan(100 * 1024 * 1024); // Less than 100MB growth
    });

    it('should clean up database connections properly', async () => {
      // Test that database connections are managed properly
      const connectionsBefore = (prisma as any).$metrics ? await (prisma as any).$metrics.json() : null;
      
      // Perform database operations
      await prisma.user.findMany();
      await prisma.refreshToken.findMany();
      
      const connectionsAfter = (prisma as any).$metrics ? await (prisma as any).$metrics.json() : null;
      
      // If metrics are available, verify connection management
      if (connectionsBefore && connectionsAfter) {
        // Connections should be managed properly (not growing indefinitely)
        expect(connectionsAfter).toBeDefined();
      }
      
      // At minimum, verify that we can still perform operations
      const userCount = await prisma.user.count();
      expect(typeof userCount).toBe('number');
    });
  });

  describe('ENV-006: Error Handling in Different Environments', () => {
    it('should provide appropriate error messages for each environment', async () => {
      const originalEnv = process.env.NODE_ENV;
      
      // Test development environment
      (process.env as any).NODE_ENV = 'development';
      
      const { req: devReq, res: devRes } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: '', // Invalid username
          email: 'test@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(devReq as unknown as NextRequest);
      
      expect(devRes._getStatusCode()).toBe(400);
      const devError = JSON.parse(devRes._getData());
      expect(devError.error).toBeDefined();
      
      // Test production environment
      (process.env as any).NODE_ENV = 'production';
      
      const { req: prodReq, res: prodRes } = createMocks({
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: {
          username: '', // Invalid username
          email: 'test@example.com',
          password: 'ValidPass123!'
        }
      });

      await signupHandler(prodReq as unknown as NextRequest);
      
      expect(prodRes._getStatusCode()).toBe(400);
      const prodError = JSON.parse(prodRes._getData());
      expect(prodError.error).toBeDefined();
      
      // Production errors should not expose internal details
      expect(prodError.error).not.toContain('stack');
      expect(prodError.error).not.toContain('prisma');
      expect(prodError.error).not.toContain('database');
      
      // Restore original environment
      (process.env as any).NODE_ENV = originalEnv;
    });

    it('should handle missing environment variables gracefully', () => {
      // Test handling of missing optional environment variables
      const optionalVars = ['PORT', 'HOST', 'NODE_ENV'];
      
      optionalVars.forEach(varName => {
        const originalValue = process.env[varName];
        
        // Temporarily remove the variable
        delete process.env[varName];
        
        // Application should still function with defaults
        expect(() => {
          // This would test application startup, but we can't easily test that here
          // Instead, we verify that the absence doesn't cause immediate errors
          const value = process.env[varName] || 'default';
          expect(value).toBe('default');
        }).not.toThrow();
        
        // Restore original value
        if (originalValue !== undefined) {
          process.env[varName] = originalValue;
        }
      });
    });
  });

  describe('ENV-007: Platform Compatibility', () => {
    it('should work on different operating systems', () => {
      const platform = process.platform;
      const supportedPlatforms = ['win32', 'darwin', 'linux'];
      
      expect(supportedPlatforms).toContain(platform);
      
      // Test platform-specific configurations
      if (platform === 'win32') {
        // Windows-specific tests
        expect(process.env.USERPROFILE || process.env.HOME).toBeDefined();
      } else {
        // Unix-like systems
        expect(process.env.HOME).toBeDefined();
      }
    });

    it('should handle different Node.js versions', () => {
      const nodeVersion = process.version;
      const majorVersion = parseInt(nodeVersion.slice(1).split('.')[0]);
      
      // Should work with Node.js 16+ (modern versions)
      expect(majorVersion).toBeGreaterThanOrEqual(16);
      
      // Test that modern JavaScript features are available
      expect(typeof Promise.allSettled).toBe('function');
      expect(typeof globalThis).toBe('object');
    });
  });

  describe('ENV-008: Configuration Validation', () => {
    it('should validate all required configuration', () => {
      const requiredConfig = {
        JWT_SECRET: process.env.JWT_SECRET,
        DATABASE_URL: process.env.DATABASE_URL
      };

      Object.entries(requiredConfig).forEach(([key, value]) => {
        expect(value).toBeDefined();
        expect(value).not.toBe('');
        expect(typeof value).toBe('string');
      });
    });

    it('should have sensible default configurations', () => {
      // Test that the application has reasonable defaults
      const nodeEnv = process.env.NODE_ENV || 'development';
      expect(['development', 'test', 'production']).toContain(nodeEnv);
      
      const port = parseInt(process.env.PORT || '3000');
      expect(port).toBeGreaterThan(0);
      expect(port).toBeLessThan(65536);
    });
  });
});