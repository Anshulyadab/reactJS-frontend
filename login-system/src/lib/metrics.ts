import { register, Counter, Histogram, collectDefaultMetrics } from 'prom-client';

// Enable default metrics collection
collectDefaultMetrics({ register });

// Authentication metrics
export const authMetrics = {
  // Counters
  loginAttempts: new Counter({
    name: 'auth_login_attempts_total',
    help: 'Total number of login attempts',
    labelNames: ['status', 'method'] // status: success/failure, method: password/2fa/backup
  }),

  refreshTokens: new Counter({
    name: 'auth_refresh_tokens_total',
    help: 'Total number of refresh token requests',
    labelNames: ['status'] // status: success/failure
  }),

  sessionCreations: new Counter({
    name: 'auth_sessions_created_total',
    help: 'Total number of sessions created',
    labelNames: ['user_role']
  }),

  adminActions: new Counter({
    name: 'auth_admin_actions_total',
    help: 'Total number of admin actions performed',
    labelNames: ['action', 'target_role'] // action: promote/delete/list, target_role: USER/ADMIN
  }),

  securityEvents: new Counter({
    name: 'auth_security_events_total',
    help: 'Total number of security events',
    labelNames: ['event_type', 'severity'] // event_type: failed_login/token_reuse/suspicious_activity
  }),

  // Histograms
  loginDuration: new Histogram({
    name: 'auth_login_duration_seconds',
    help: 'Duration of login requests in seconds',
    buckets: [0.1, 0.5, 1, 2, 5, 10]
  }),

  refreshDuration: new Histogram({
    name: 'auth_refresh_duration_seconds',
    help: 'Duration of refresh token requests in seconds',
    buckets: [0.05, 0.1, 0.25, 0.5, 1, 2]
  }),

  apiResponseTime: new Histogram({
    name: 'auth_api_response_time_seconds',
    help: 'API response time in seconds',
    labelNames: ['endpoint', 'method', 'status_code'],
    buckets: [0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5]
  })
};

// Register all metrics
Object.values(authMetrics).forEach(metric => {
  register.registerMetric(metric);
});

// Helper functions for common metric operations
export const recordLogin = (success: boolean, method: 'password' | '2fa' | 'backup' = 'password') => {
  authMetrics.loginAttempts.inc({
    status: success ? 'success' : 'failure',
    method
  });
};

export const recordRefresh = (success: boolean) => {
  authMetrics.refreshTokens.inc({
    status: success ? 'success' : 'failure'
  });
};

export const recordSession = (userRole: string) => {
  authMetrics.sessionCreations.inc({ user_role: userRole });
};

export const recordAdminAction = (action: string, targetRole: string) => {
  authMetrics.adminActions.inc({ action, target_role: targetRole });
};

export const recordSecurityEvent = (eventType: string, severity: 'low' | 'medium' | 'high' = 'medium') => {
  authMetrics.securityEvents.inc({ event_type: eventType, severity });
};

export const measureLoginTime = () => {
  return authMetrics.loginDuration.startTimer();
};

export const measureRefreshTime = () => {
  return authMetrics.refreshDuration.startTimer();
};

export const measureApiTime = (endpoint: string, method: string, statusCode: number) => {
  return authMetrics.apiResponseTime.startTimer({ endpoint, method, status_code: statusCode.toString() });
};

// Export the registry for the metrics endpoint
export { register };