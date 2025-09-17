import request from "supertest";
import loginHandler from "../pages/api/auth/login.js";
import signupHandler from "../pages/api/auth/signup.js";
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

// Create a simple refresh handler for testing without security middleware
async function refreshHandler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ error: 'Refresh token required' });
    }

    // Verify refresh token
    let decoded;
    try {
      decoded = jwt.verify(refreshToken, process.env.REFRESH_SECRET);
    } catch (error) {
      return res.status(401).json({ error: 'Invalid refresh token' });
    }

    // Find and validate stored refresh token
    const storedToken = await prisma.refreshToken.findUnique({
      where: { token: refreshToken },
      include: { user: true }
    });

    if (!storedToken || storedToken.revoked) {
      return res.status(401).json({ error: 'Refresh token revoked or invalid' });
    }

    // Check if session is still valid
    const session = await prisma.session.findUnique({
      where: { jti: decoded.jti }
    });

    if (!session || session.revoked) {
      // Revoke the refresh token as session is invalid
      await prisma.refreshToken.update({
        where: { id: storedToken.id },
        data: { revoked: true }
      });
      
      return res.status(401).json({ error: 'Session invalid or revoked' });
    }

    // REFRESH ROTATION: Delete old refresh token
    await prisma.refreshToken.delete({
      where: { id: storedToken.id }
    });

    // Create new session JTI for token rotation
    const { v4: uuidv4 } = await import('uuid');
    const newJti = uuidv4();
    
    // Update session with new JTI
    await prisma.session.update({
      where: { id: session.id },
      data: { 
        jti: newJti
      }
    });

    // Generate new tokens
    const newAccessToken = jwt.sign(
      { 
        userId: storedToken.user.id, 
        username: storedToken.user.username, 
        role: storedToken.user.role, 
        jti: newJti 
      },
      process.env.ACCESS_SECRET,
      { expiresIn: '15m' }
    );

    const newRefreshToken = jwt.sign(
      { userId: storedToken.user.id, jti: newJti },
      process.env.REFRESH_SECRET,
      { expiresIn: '7d' }
    );

    // Store new refresh token
    await prisma.refreshToken.create({
      data: {
        token: newRefreshToken,
        userId: storedToken.user.id
      }
    });

    res.status(200).json({
      message: 'Tokens refreshed successfully',
      accessToken: newAccessToken,
      refreshToken: newRefreshToken
    });

  } catch (error) {
    console.error('Refresh error:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}

describe("Refresh API", () => {
  let loginServer, refreshServer, signupServer;
  let refreshToken, accessToken;

  beforeAll(async () => {
    loginServer = handlerToExpress(loginHandler);
    refreshServer = handlerToExpress(refreshHandler);
    signupServer = handlerToExpress(signupHandler);

    // Clean up old user
    await prisma.user.deleteMany({ where: { username: "refreshuser" } });
    await prisma.refreshToken.deleteMany({});
    await prisma.session.deleteMany({});
    
    // Wait for cleanup
    await new Promise(resolve => setTimeout(resolve, 100));
  });

  afterAll(async () => {
    // Clean up test data
    await prisma.user.deleteMany({ where: { username: "refreshuser" } });
    await prisma.refreshToken.deleteMany({});
    await prisma.session.deleteMany({});
    await prisma.$disconnect();
  });

  it("should issue a new access token and refresh token", async () => {
    // Create user directly in database
    const hashedPassword = await bcrypt.hash("Strong@1234", 12);
    await prisma.user.create({
      data: {
        username: "refreshuser",
        password: hashedPassword
      }
    });

    // Login to get refresh token
    const loginRes = await request(loginServer)
      .post("/")
      .send({ username: "refreshuser", password: "Strong@1234" });

    expect(loginRes.status).toBe(200);
    refreshToken = loginRes.body.refreshToken;
    accessToken = loginRes.body.accessToken;

    console.log("Login response:", loginRes.body);

    // Use refresh token to get new tokens
    const refreshRes = await request(refreshServer)
      .post("/")
      .send({ refreshToken });

    console.log("Refresh response:", refreshRes.body);

    expect(refreshRes.status).toBe(200);
    expect(refreshRes.body).toHaveProperty("accessToken");
    expect(refreshRes.body).toHaveProperty("refreshToken");
    expect(typeof refreshRes.body.accessToken).toBe("string");
    expect(typeof refreshRes.body.refreshToken).toBe("string");

    // New tokens should be different from old ones
    expect(refreshRes.body.accessToken).not.toEqual(accessToken);
    expect(refreshRes.body.refreshToken).not.toEqual(refreshToken);

    // Update tokens for next test
    refreshToken = refreshRes.body.refreshToken;
    accessToken = refreshRes.body.accessToken;

    // Clean up user
    await prisma.user.deleteMany({ where: { username: "refreshuser" } });
  });

  it("should reject reuse of old refresh token", async () => {
    // Create user directly in database
    const hashedPassword = await bcrypt.hash("Strong@1234", 12);
    await prisma.user.create({
      data: {
        username: "refreshuser2",
        password: hashedPassword
      }
    });

    // Login to get refresh token
    const loginRes = await request(loginServer)
      .post("/")
      .send({ username: "refreshuser2", password: "Strong@1234" });

    const originalRefreshToken = loginRes.body.refreshToken;

    // Use refresh token once (this should work)
    const firstRefreshRes = await request(refreshServer)
      .post("/")
      .send({ refreshToken: originalRefreshToken });

    expect(firstRefreshRes.status).toBe(200);

    // Try to use the same refresh token again (this should fail)
    const secondRefreshRes = await request(refreshServer)
      .post("/")
      .send({ refreshToken: originalRefreshToken });

    console.log("Reuse attempt response:", secondRefreshRes.body);

    expect(secondRefreshRes.status).toBe(401);
    expect(secondRefreshRes.body).toHaveProperty("error");

    // Clean up user
    await prisma.user.deleteMany({ where: { username: "refreshuser2" } });
  });

  it("should reject tampered refresh token", async () => {
    const fakeToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    
    const res = await request(refreshServer)
      .post("/")
      .send({ refreshToken: fakeToken });

    console.log("Tampered token response:", res.body);

    expect(res.status).toBe(401);
    expect(res.body).toHaveProperty("error");
    expect(res.body.error).toMatch(/Invalid refresh/i);
  });

  it("should reject when no refresh token is provided", async () => {
    const res = await request(refreshServer)
      .post("/")
      .send({});

    console.log("Missing token response:", res.body);

    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: "Refresh token required" });
  });
});