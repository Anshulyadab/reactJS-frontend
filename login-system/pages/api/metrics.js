import { register } from 'prom-client';

// Simple metrics counters for the test
let authLoginsTotal = 0;
let authFailuresTotal = 0;

// Helper functions to increment counters
export const incrementLoginSuccess = () => {
  authLoginsTotal++;
};

export const incrementLoginFailure = () => {
  authFailuresTotal++;
};

export default async function handler(req, res) {
  if (req.method !== 'GET') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    // Set Prometheus text format headers
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');

    // Build metrics text in Prometheus format
    const metrics = [];

    // App uptime metric
    metrics.push('# HELP app_up 1 if app is up');
    metrics.push('# TYPE app_up gauge');
    metrics.push('app_up 1');
    metrics.push('');

    // Auth login success counter
    metrics.push('# HELP auth_logins_total Total number of successful logins');
    metrics.push('# TYPE auth_logins_total counter');
    metrics.push(`auth_logins_total ${authLoginsTotal}`);
    metrics.push('');

    // Auth failure counter
    metrics.push('# HELP auth_failures_total Total number of failed login attempts');
    metrics.push('# TYPE auth_failures_total counter');
    metrics.push(`auth_failures_total ${authFailuresTotal}`);
    metrics.push('');

    // Try to get prom-client metrics if available
    try {
      const promMetrics = await register.metrics();
      if (promMetrics) {
        metrics.push(promMetrics);
      }
    } catch (error) {
      // Ignore prom-client errors for this simple implementation
    }

    const metricsText = metrics.join('\n');
    res.status(200).send(metricsText);
  } catch (error) {
    console.error('Metrics endpoint error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}