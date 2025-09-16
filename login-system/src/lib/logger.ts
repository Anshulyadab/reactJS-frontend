import pino from 'pino';
import { v4 as uuidv4 } from 'uuid';

// Create logger instance with structured configuration
export const logger = pino({
  level: process.env.LOG_LEVEL || 'info',
  formatters: {
    level: (label) => {
      return { level: label };
    },
  },
  timestamp: pino.stdTimeFunctions.isoTime,
  ...(process.env.NODE_ENV === 'development' && {
    transport: {
      target: 'pino-pretty',
      options: {
        colorize: true,
        translateTime: 'SYS:standard',
        ignore: 'pid,hostname',
      },
    },
  }),
});

// Request ID context storage
const requestContexts = new Map<string, string>();

// Generate and store request ID
export const generateRequestId = (): string => {
  const requestId = uuidv4();
  return requestId;
};

// Create child logger with request context
export const createRequestLogger = (requestId: string, additionalContext?: Record<string, any>) => {
  return logger.child({
    reqId: requestId,
    ...additionalContext,
  });
};

// Authentication specific logging functions
export const logAuthEvent = (
  requestId: string,
  event: string,
  details: {
    userId?: string;
    email?: string;
    ipAddress?: string;
    userAgent?: string;
    success?: boolean;
    error?: string;
    duration?: number;
  }
) => {
  const authLogger = createRequestLogger(requestId, { component: 'auth' });
  
  if (details.success === false || details.error) {
    authLogger.warn({
      event,
      ...details,
    }, `Authentication event: ${event}`);
  } else {
    authLogger.info({
      event,
      ...details,
    }, `Authentication event: ${event}`);
  }
};

// Security event logging
export const logSecurityEvent = (
  requestId: string,
  event: string,
  severity: 'low' | 'medium' | 'high',
  details: {
    userId?: string;
    ipAddress?: string;
    userAgent?: string;
    description: string;
    metadata?: Record<string, any>;
  }
) => {
  const securityLogger = createRequestLogger(requestId, { 
    component: 'security',
    severity 
  });
  
  const logLevel = severity === 'high' ? 'error' : severity === 'medium' ? 'warn' : 'info';
  
  securityLogger[logLevel]({
    event,
    severity,
    ...details,
  }, `Security event: ${event}`);
};

// Admin action logging
export const logAdminAction = (
  requestId: string,
  action: string,
  details: {
    adminUserId: string;
    adminEmail: string;
    targetUserId?: string;
    targetEmail?: string;
    ipAddress?: string;
    userAgent?: string;
    success: boolean;
    error?: string;
  }
) => {
  const adminLogger = createRequestLogger(requestId, { component: 'admin' });
  
  if (details.success) {
    adminLogger.info({
      action,
      ...details,
    }, `Admin action: ${action}`);
  } else {
    adminLogger.error({
      action,
      ...details,
    }, `Admin action failed: ${action}`);
  }
};

// API request logging
export const logApiRequest = (
  requestId: string,
  details: {
    method: string;
    url: string;
    statusCode: number;
    duration: number;
    userId?: string;
    ipAddress?: string;
    userAgent?: string;
    error?: string;
  }
) => {
  const apiLogger = createRequestLogger(requestId, { component: 'api' });
  
  if (details.statusCode >= 400) {
    apiLogger.warn({
      ...details,
    }, `API request: ${details.method} ${details.url}`);
  } else {
    apiLogger.info({
      ...details,
    }, `API request: ${details.method} ${details.url}`);
  }
};

// Database operation logging
export const logDatabaseOperation = (
  requestId: string,
  operation: string,
  details: {
    table: string;
    duration?: number;
    recordCount?: number;
    error?: string;
    success: boolean;
  }
) => {
  const dbLogger = createRequestLogger(requestId, { component: 'database' });
  
  if (details.success) {
    dbLogger.debug({
      operation,
      ...details,
    }, `Database operation: ${operation} on ${details.table}`);
  } else {
    dbLogger.error({
      operation,
      ...details,
    }, `Database operation failed: ${operation} on ${details.table}`);
  }
};

// Export default logger for general use
export default logger;