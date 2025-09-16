import { describe, it, expect, beforeEach, afterAll } from '@jest/globals';
import { PrismaClient } from '@prisma/client';
import { NextRequest, NextResponse } from 'next/server';
import jwt from 'jsonwebtoken';
import { authenticate, AuthRequest } from '../src/middleware/auth';

const prisma = new PrismaClient();

describe('🔐 JWT Middleware Tests', () => {
  let testUserId: string;
  let validToken: string;
  let expiredToken: string;
  let invalidToken: string;

  beforeEach(async () => {
    // Clean up test data
    await prisma.auditLog.deleteMany();
    await prisma.session.deleteMany();
    await prisma.refreshToken.deleteMany();
    await prisma.user.deleteMany();

    // Create test user
    const user = await prisma.user.create({
      data: {
        username: 'jwtuser',
        email: 'jwt@example.com',
        password: 'hashedpassword',
        role: 'USER'
      }
    });
    testUserId = user.id;

    // Create valid token with username instead of email
    validToken = jwt.sign(
      { id: testUserId, username: 'jwtuser', role: 'USER', jti: 'test-jti' },
      process.env.JWT_SECRET!,
      { expiresIn: '15m' }
    );

    // Create expired token
    expiredToken = jwt.sign(
      { id: testUserId, username: 'jwtuser', role: 'USER', jti: 'expired-jti' },
      process.env.JWT_SECRET!,
      { expiresIn: '-1h' } // Already expired
    );

    // Create invalid token with wrong secret
    invalidToken = jwt.sign(
      { id: testUserId, username: 'jwtuser', role: 'USER', jti: 'invalid-jti' },
      'wrong-secret',
      { expiresIn: '15m' }
    );

    // Create session for valid token
    await prisma.session.create({
      data: {
        jti: 'test-jti',
        userId: testUserId,
        ipAddress: '127.0.0.1',
        userAgent: 'test-agent',
        lastSeen: new Date()
      }
    });
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  describe('Token Validation', () => {
    it('JWT-001: Should accept valid JWT token', async () => {
      const request = new NextRequest('http://localhost:3000/api/protected', {
        headers: {
          'Authorization': `Bearer ${validToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      // If middleware passes, it should return null (no error)
      expect(response).toBeNull();
      expect(request.user).toBeDefined();
      expect(request.user?.id).toBe(testUserId);
    });

    it('JWT-002: Should reject request without Authorization header', async () => {
      const request = new NextRequest('http://localhost:3000/api/protected', {
        headers: {
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      expect(response).not.toBeNull();
      expect(response!.status).toBe(401);
      
      const data = await response!.json();
      expect(data.error).toBe('Unauthorized');
    });

    it('JWT-003: Should reject malformed Authorization header', async () => {
      const request = new NextRequest('http://localhost:3000/api/protected', {
        headers: {
          'Authorization': 'InvalidFormat token123',
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      expect(response).not.toBeNull();
      expect(response!.status).toBe(401);
      
      const data = await response!.json();
      expect(data.error).toBe('Unauthorized');
    });

    it('JWT-004: Should reject expired JWT token', async () => {
      const request = new NextRequest('http://localhost:3000/api/protected', {
        headers: {
          'Authorization': `Bearer ${expiredToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      expect(response).not.toBeNull();
      expect(response!.status).toBe(401);
      
      const data = await response!.json();
      expect(data.error).toBe('Invalid token');
    });

    it('JWT-005: Should reject JWT token with invalid signature', async () => {
      const request = new NextRequest('http://localhost:3000/api/protected', {
        headers: {
          'Authorization': `Bearer ${invalidToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      expect(response).not.toBeNull();
      expect(response!.status).toBe(401);
      
      const data = await response!.json();
      expect(data.error).toBe('Invalid token');
    });

    it('JWT-006: Should reject completely malformed JWT token', async () => {
      const request = new NextRequest('http://localhost:3000/api/protected', {
        headers: {
          'Authorization': 'Bearer not.a.valid.jwt.token',
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      expect(response).not.toBeNull();
      expect(response!.status).toBe(401);
      
      const data = await response!.json();
      expect(data.error).toBe('Invalid token');
    });
  });

  describe('User Validation', () => {
    it('JWT-007: Should reject token for non-existent user', async () => {
      // Delete the user but keep the session
      await prisma.user.delete({
        where: { id: testUserId }
      });

      const request = new NextRequest('http://localhost:3000/api/protected', {
        headers: {
          'Authorization': `Bearer ${validToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      expect(response).not.toBeNull();
      expect(response!.status).toBe(401);
      
      const data = await response!.json();
      expect(data.error).toBe('User not found');
    });
  });

  describe('Token Claims Validation', () => {
    it('JWT-008: Should reject token without required claims', async () => {
      const tokenWithoutClaims = jwt.sign(
        { someField: 'value' }, // Missing id, username, role
        process.env.JWT_SECRET!,
        { expiresIn: '15m' }
      );

      const request = new NextRequest('http://localhost:3000/api/protected', {
        headers: {
          'Authorization': `Bearer ${tokenWithoutClaims}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      expect(response).not.toBeNull();
      expect(response!.status).toBe(401);
      
      const data = await response!.json();
      expect(data.error).toBe('Invalid token');
    });

    it('JWT-009: Should validate token with all required claims', async () => {
      const request = new NextRequest('http://localhost:3000/api/protected', {
        headers: {
          'Authorization': `Bearer ${validToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      // Should pass validation (return null)
      expect(response).toBeNull();
      expect(request.user).toBeDefined();
      expect(request.user?.username).toBe('jwtuser');
    });
  });
});
