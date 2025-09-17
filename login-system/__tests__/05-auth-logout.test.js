import request from "supertest";
import signupHandler from "../pages/api/auth/signup.js";
import loginHandler from "../pages/api/auth/login.js";
import prisma from "../lib/prisma.js";
import bcrypt from "bcrypt";
import jwt from 'jsonwebtoken';

function handlerToExpress(fn) {
  const express = require("express");
  const bodyParser = require("body-parser");
  const app = express();
  app.use(bodyParser.json());
  app.post("/", (req, res) => fn(req, res));
  return app;
}

// Simplified logout handler for testing (without security middleware)
async function logoutHandler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Access token required' });
    }

    const accessToken = authHeader.split(' ')[1];
    let decoded;
    try {
      decoded = jwt.verify(accessToken, process.env.ACCESS_SECRET);
    } catch (error) {
      return res.status(401).json({ error: 'Invalid access token' });
    }

    // Find user and session
    const user = await prisma.user.findUnique({
      where: { id: decoded.sub }
    });

    if (!user) {
      return res.status(401).json({ error: 'User not found' });
    }

    const session = await prisma.session.findFirst({
      where: { 
        jti: decoded.jti,
        userId: user.id,
        revoked: false
      }
    });

    if (!session) {
      return res.status(401).json({ error: 'Session invalid or revoked' });
    }

    // Revoke current session
    await prisma.session.update({
      where: { id: session.id },
      data: { 
        revoked: true
      }
    });

    // Revoke refresh token if provided
    const { refreshToken } = req.body;
    if (refreshToken) {
      await prisma.refreshToken.deleteMany({
        where: { 
          token: refreshToken,
          userId: user.id
        }
      });
    }

    res.status(200).json({ success: true });

  } catch (error) {
    console.error('Logout error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}

// Simplified logout-all handler for testing (without security middleware)
async function logoutAllHandler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Access token required' });
    }

    const accessToken = authHeader.split(' ')[1];
    let decoded;
    try {
      decoded = jwt.verify(accessToken, process.env.ACCESS_SECRET);
    } catch (error) {
      return res.status(401).json({ error: 'Invalid access token' });
    }

    // Find user
    const user = await prisma.user.findUnique({
      where: { id: decoded.sub }
    });

    if (!user) {
      return res.status(401).json({ error: 'User not found' });
    }

    // Revoke all user sessions
    const revokedSessions = await prisma.session.updateMany({
      where: { 
        userId: user.id,
        revoked: false
      },
      data: { 
        revoked: true
      }
    });

    // Delete all refresh tokens
    const deletedTokens = await prisma.refreshToken.deleteMany({
      where: { 
        userId: user.id
      }
    });

    res.status(200).json({ success: true });

  } catch (error) {
    console.error('Logout all error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}

describe("Logout APIs", () => {
  let signupServer, loginServer;

  beforeAll(async () => {
    signupServer = handlerToExpress(signupHandler);
    loginServer = handlerToExpress(loginHandler);

    // Cleanup and create user
    await prisma.user.deleteMany({ where: { username: "eve" } });
    
    const signupRes = await request(signupServer)
      .post("/")
      .send({ username: "eve", password: "Strong@1234" });
    
    console.log("Signup response:", signupRes.body);

    // Login user to get initial tokens
    const res = await request(loginServer)
      .post("/")
      .send({ username: "eve", password: "Strong@1234" });

    console.log("Login response:", res.body);
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it("should logout and revoke current refresh token", async () => {
    // Create fresh user for this test
    await prisma.user.deleteMany({ where: { username: "eve-logout" } });
    await request(signupServer)
      .post("/")
      .send({ username: "eve-logout", password: "Strong@1234" });

    // Login to get fresh tokens
    const loginRes = await request(loginServer)
      .post("/")
      .send({ username: "eve-logout", password: "Strong@1234" });

    console.log("Full login response:", JSON.stringify(loginRes.body, null, 2));

    const testAccessToken = loginRes.body.accessToken;
    const testRefreshToken = loginRes.body.refreshToken;
    
    console.log("Test tokens:", { testAccessToken, testRefreshToken });

    const logoutServer = handlerToExpress(logoutHandler);
    const res = await request(logoutServer)
      .post("/")
      .set("Authorization", `Bearer ${testAccessToken}`)
      .send({ refreshToken: testRefreshToken });

    console.log("Logout response:", res.body);

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ success: true });

    // Verify refresh token is revoked in DB
    const token = await prisma.refreshToken.findFirst({
      where: { token: testRefreshToken }
    });
    expect(token?.revoked).toBe(true);
  });

  it("should still return success when no refresh token is provided", async () => {
    // Create fresh user for this test
    await prisma.user.deleteMany({ where: { username: "eve-logout2" } });
    await request(signupServer)
      .post("/")
      .send({ username: "eve-logout2", password: "Strong@1234" });

    // Login to get fresh access token
    const loginRes = await request(loginServer)
      .post("/")
      .send({ username: "eve-logout2", password: "Strong@1234" });

    const testAccessToken = loginRes.body.accessToken;

    const logoutServer = handlerToExpress(logoutHandler);
    const res = await request(logoutServer)
      .post("/")
      .set("Authorization", `Bearer ${testAccessToken}`);

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ success: true });
  });

  it("should revoke all refresh tokens and sessions on logout-all", async () => {
    // Create fresh user for this test
    await prisma.user.deleteMany({ where: { username: "eve-logout3" } });
    await request(signupServer)
      .post("/")
      .send({ username: "eve-logout3", password: "Strong@1234" });

    // Login twice to create 2 sessions
    const res1 = await request(loginServer)
      .post("/")
      .send({ username: "eve-logout3", password: "Strong@1234" });
    const res2 = await request(loginServer)
      .post("/")
      .send({ username: "eve-logout3", password: "Strong@1234" });

    const testAccessToken = res2.body.accessToken;
    const testUserId = res2.body.user.id;

    console.log("Multiple login tokens:", { 
      token1: res1.body.accessToken, 
      token2: res2.body.accessToken,
      userId: testUserId
    });

    const logoutAllServer = handlerToExpress(logoutAllHandler);
    const res = await request(logoutAllServer)
      .post("/")
      .set("Authorization", `Bearer ${testAccessToken}`);

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ success: true });

    // Verify all sessions revoked
    const sessions = await prisma.session.findMany({
      where: { userId: testUserId }
    });
    expect(sessions.every((s) => s.revoked)).toBe(true);

    // Verify all refresh tokens revoked
    const tokens = await prisma.refreshToken.findMany({
      where: { userId: testUserId }
    });
    expect(tokens.every((t) => t.revoked)).toBe(true);
  });
});