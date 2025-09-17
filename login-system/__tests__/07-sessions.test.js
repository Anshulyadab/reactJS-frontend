import request from "supertest";
import signupHandler from "../pages/api/auth/signup.js";
import loginHandler from "../pages/api/auth/login.js";
import sessionsIndexHandler from "../pages/api/sessions/index.js";
import sessionIdHandler from "../pages/api/sessions/[id].js";
import { prisma } from "../lib/prisma.js";

function handlerToExpress(fn) {
  const express = require("express");
  const bodyParser = require("body-parser");
  const app = express();
  app.use(bodyParser.json());
  
  // Add logging middleware
  app.use((req, res, next) => {
    console.log(`Express middleware: ${req.method} ${req.path} - params:`, req.params, 'query:', req.query);
    next();
  });
  
  // Dynamic route handler for /sessions/[id] - MUST come before root handler
    app.delete("/sessions/:id", async (req, res) => {
      try {
        console.log('=== DYNAMIC ROUTE HANDLER CALLED ===');
        console.log('Dynamic route handler called for DELETE /sessions/:id');
        console.log('Route params:', req.params);
        console.log('Route query:', req.query);
        console.log('Request URL:', req.url);
        console.log('Request path:', req.path);
        
        // Use Object.defineProperty to properly set the query property
        Object.defineProperty(req, 'query', {
          value: { ...req.query, ...req.params },
          writable: true,
          enumerable: true,
          configurable: true
        });
        console.log('Updated query after params merge:', req.query);
        
        console.log('=== CALLING HANDLER NOW ===');
        console.log('Handler function:', typeof sessionIdHandler);
        
        // Call the actual handler
        await sessionIdHandler(req, res);
        console.log('Handler function completed');
      } catch (error) {
        console.error('Error in dynamic route handler:', error);
        if (!res.headersSent) {
          res.status(500).json({ error: 'Error in dynamic route handler' });
        }
      }
    });
  
  // For root routes (signup, login, etc.)
  app.use("/", async (req, res) => {
    console.log('Root route handler called');
    try {
      await fn(req, res);
    } catch (error) {
      console.error('Error in root route handler:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  });
  
  return app;
}

describe("Sessions APIs", () => {
  let signupServer, loginServer, sessionsServer, sessionIdServer;
  let accessToken;
  let userId;

  beforeAll(async () => {
    signupServer = handlerToExpress(signupHandler);
    loginServer = handlerToExpress(loginHandler);
    sessionsServer = handlerToExpress(sessionsIndexHandler);
    sessionIdServer = handlerToExpress(sessionIdHandler);

    // Clean old user
    await prisma.user.deleteMany({ where: { username: "george" } });

    // Signup & login
    const signupRes = await request(signupServer)
      .post("/")
      .send({ username: "george", password: "Strong@1234" });
    
    console.log('Signup response status:', signupRes.status);
    console.log('Signup response body:', signupRes.body);

    const loginRes = await request(loginServer)
      .post("/")
      .send({ username: "george", password: "Strong@1234" });

    console.log('Login response status:', loginRes.status);
    console.log('Login response body:', loginRes.body);
    
    if (!loginRes.body || !loginRes.body.accessToken) {
      throw new Error('Login failed - no access token received');
    }

    accessToken = loginRes.body.accessToken;
    const decoded = JSON.parse(
      Buffer.from(accessToken.split(".")[1], "base64").toString()
    );
    userId = decoded.sub;
    
    console.log('Access token received:', accessToken ? 'yes' : 'no');
    console.log('User ID:', userId);
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it("should list active sessions", async () => {
    const res = await request(sessionsServer)
      .get("/")
      .set("Authorization", `Bearer ${accessToken}`);

    console.log('Response status:', res.status);
    console.log('Response body:', res.body);
    
    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty("sessions");
    expect(Array.isArray(res.body.sessions)).toBe(true);
    expect(res.body.sessions[0]).toMatchObject({
      userId: userId,
    });
  });

  it("should revoke a single session by ID", async () => {
    const sessions = await prisma.session.findMany({ where: { userId } });
    const target = sessions[0];
    
    console.log('=== TEST: About to make DELETE request ===');
    console.log('Target session ID:', target.id);
    console.log('Target session userId:', target.userId);
    console.log('Access token:', accessToken ? 'present' : 'missing');
    console.log('Request URL will be:', `/sessions/${target.id}`);

    const res = await request(sessionIdServer)
      .delete(`/sessions/${target.id}`)
      .set("Authorization", `Bearer ${accessToken}`);

    console.log('=== TEST: Response received ===');
    console.log('Response status:', res.status);
    console.log('Response body:', res.body);
    console.log('Response headers:', res.headers);

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ success: true });

    const updated = await prisma.session.findUnique({ where: { id: target.id } });
    expect(updated).toBe(null); // Session should be deleted, not revoked
  });

  it("should revoke all sessions for the user", async () => {
    // Login twice to generate new sessions
    await request(loginServer)
      .post("/")
      .send({ username: "george", password: "Strong@1234" });
    await request(loginServer)
      .post("/")
      .send({ username: "george", password: "Strong@1234" });

    const res = await request(sessionsServer)
      .delete("/")
      .set("Authorization", `Bearer ${accessToken}`);

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ success: true });

    const sessions = await prisma.session.findMany({ where: { userId } });
    expect(sessions.length).toBe(0); // All sessions should be deleted
  });

  it("should reject session access without access token", async () => {
    const res = await request(sessionsServer).get("/");
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "Access token required" });
  });
});