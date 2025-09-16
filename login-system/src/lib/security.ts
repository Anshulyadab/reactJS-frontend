import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { NextRequest, NextResponse } from 'next/server';
import { v4 as uuidv4 } from 'uuid';
import { generateRequestId, logSecurityEvent, logApiRequest } from './logger';

// Security headers configuration
export const securityHeaders = {
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'X-XSS-Protection': '1; mode=block',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy': [
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: https:",
    "font-src 'self'",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'"
  ].join('; ')
};

// Trusted origins for CORS
const TRUSTED_ORIGINS = [
  'http://localhost:3000',
  'https://localhost:3000',
  process.env.FRONTEND_URL || 'http://localhost:3000'
].filter(Boolean);

// Rate limiting store (in-memory for development)
const rateLimitStore = new Map<string, { count: number; resetTime: number }>();

// Rate limiter configuration
export const createRateLimit = (windowMs: number, max: number) => {
  return async (req: NextRequest): Promise<NextResponse | null> => {
    const ip = getClientIP(req);
    const now = Date.now();
    const key = `${ip}:${req.nextUrl.pathname}`;
    
    // Clean up expired entries
    for (const [k, v] of rateLimitStore.entries()) {
      if (now > v.resetTime) {
        rateLimitStore.delete(k);
      }
    }
    
    const current = rateLimitStore.get(key);
    
    if (!current || now > current.resetTime) {
      // Reset or create new entry
      rateLimitStore.set(key, {
        count: 1,
        resetTime: now + windowMs
      });
      return null;
    }
    
    if (current.count >= max) {
      return new NextResponse(
        JSON.stringify({ 
          error: 'Too Many Requests',
          message: 'Rate limit exceeded. Please try again later.',
          retryAfter: Math.ceil((current.resetTime - now) / 1000)
        }),
        {
          status: 429,
          headers: {
            'Content-Type': 'application/json',
            'Retry-After': Math.ceil((current.resetTime - now) / 1000).toString(),
            'X-RateLimit-Limit': max.toString(),
            'X-RateLimit-Remaining': '0',
            'X-RateLimit-Reset': Math.ceil(current.resetTime / 1000).toString()
          }
        }
      );
    }
    
    // Increment counter
    current.count++;
    rateLimitStore.set(key, current);
    
    return null;
  };
};

// Login rate limiter (5 attempts per minute per IP)
export const loginRateLimit = createRateLimit(60 * 1000, 5);

// General API rate limiter (100 requests per minute per IP)
export const apiRateLimit = createRateLimit(60 * 1000, 100);

// Get client IP address
export function getClientIP(req: NextRequest): string {
  const forwarded = req.headers.get('x-forwarded-for');
  const realIP = req.headers.get('x-real-ip');
  const remoteAddr = req.headers.get('x-vercel-forwarded-for');
  
  if (forwarded) {
    return forwarded.split(',')[0].trim();
  }
  
  return realIP || remoteAddr || '127.0.0.1';
}

// CORS validation and handling
export function handleCORS(req: NextRequest): NextResponse | null {
  const origin = req.headers.get('origin');
  const method = req.method;
  
  // Handle preflight OPTIONS requests
  if (method === 'OPTIONS') {
    // Allow same-origin requests
    if (!origin) {
      return new NextResponse(null, { status: 200 });
    }
    
    // Check if origin is trusted for preflight
    if (TRUSTED_ORIGINS.includes(origin)) {
      return new NextResponse(null, {
        status: 200,
        headers: {
          'Access-Control-Allow-Origin': origin,
          'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-CSRF-Token',
          'Access-Control-Allow-Credentials': 'true',
          'Access-Control-Max-Age': '86400'
        }
      });
    } else {
      return new NextResponse(null, { status: 403 });
    }
  }
  
  // For non-preflight requests, validate origin
  if (origin && !TRUSTED_ORIGINS.includes(origin)) {
    return new NextResponse(
      JSON.stringify({ 
        error: 'Forbidden',
        message: 'Origin not allowed by CORS policy'
      }),
      {
        status: 403,
        headers: {
          'Content-Type': 'application/json'
        }
      }
    );
  }
  
  return null;
}

// Legacy function for backward compatibility
export function validateCORS(req: NextRequest): NextResponse | null {
  return handleCORS(req);
}

// Apply security headers to response
export function applySecurityHeaders(response: NextResponse, origin?: string): NextResponse {
  Object.entries(securityHeaders).forEach(([key, value]) => {
    response.headers.set(key, value);
  });
  
  // Add CORS headers if origin is provided and trusted
  if (origin && TRUSTED_ORIGINS.includes(origin)) {
    response.headers.set('Access-Control-Allow-Origin', origin);
    response.headers.set('Access-Control-Allow-Credentials', 'true');
  }
  
  return response;
}

// Secure cookie options
export const secureCookieOptions = {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'strict' as const,
  path: '/',
  maxAge: 7 * 24 * 60 * 60 * 1000 // 7 days
};

// Security middleware wrapper
export function withSecurity(handler: (req: NextRequest) => Promise<NextResponse>) {
  return async (req: NextRequest): Promise<NextResponse> => {
    const origin = req.headers.get('origin');
    
    // Handle CORS (including preflight)
    const corsResponse = handleCORS(req);
    if (corsResponse) return corsResponse;
    
    // Apply rate limiting
    const rateLimitResponse = await apiRateLimit(req);
    if (rateLimitResponse) return rateLimitResponse;
    
    // Execute handler
    const response = await handler(req);
    
    // Apply security headers with CORS
    return applySecurityHeaders(response, origin);
  };
}

// Enhanced security middleware with logging
export function withLoginSecurity(handler: (req: NextRequest) => Promise<NextResponse>) {
  return async (req: NextRequest): Promise<NextResponse> => {
    const startTime = Date.now();
    const requestId = generateRequestId();
    const clientIP = getClientIP(req);
    const userAgent = req.headers.get('user-agent') || 'unknown';
    const origin = req.headers.get('origin');
    
    try {
      // Handle CORS (including preflight)
      const corsResponse = handleCORS(req);
      if (corsResponse) {
        if (req.method !== 'OPTIONS') {
          logSecurityEvent(requestId, 'CORS_VIOLATION', 'medium', {
            ipAddress: clientIP,
            userAgent,
            description: 'CORS policy violation'
          });
        }
        return corsResponse;
      }
      
      // Apply login rate limiting
      const rateLimitResponse = await loginRateLimit(req);
      if (rateLimitResponse) {
        logSecurityEvent(requestId, 'RATE_LIMIT_EXCEEDED', 'medium', {
          ipAddress: clientIP,
          userAgent,
          description: 'Rate limit exceeded for login endpoint'
        });
        return rateLimitResponse;
      }
      
      // Execute handler
      const response = await handler(req);
      
      // Log the request
      const duration = Date.now() - startTime;
      logApiRequest(requestId, {
        method: req.method,
        url: req.url,
        statusCode: response.status,
        duration,
        ipAddress: clientIP,
        userAgent
      });
      
      // Apply security headers with CORS
      const secureResponse = applySecurityHeaders(response, origin);
      
      // Add request ID to response headers
      secureResponse.headers.set('X-Request-ID', requestId);
      
      return secureResponse;
    } catch (error) {
      const duration = Date.now() - startTime;
      logApiRequest(requestId, {
        method: req.method,
        url: req.url,
        statusCode: 500,
        duration,
        ipAddress: clientIP,
        userAgent,
        error: error instanceof Error ? error.message : 'Unknown error'
      });
      
      throw error;
    }
  };
}

// CSRF token generation and validation
export function generateCSRFToken(): string {
  return require('crypto').randomBytes(32).toString('hex');
}

export function validateCSRFToken(token: string, sessionToken: string): boolean {
  // Simple CSRF validation - in production, use more sophisticated approach
  return token && sessionToken && token.length === 64;
}