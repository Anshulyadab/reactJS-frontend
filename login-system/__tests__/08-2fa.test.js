import request from "supertest";
import signupHandler from "../pages/api/auth/signup.js";
import loginHandler from "../pages/api/auth/login.js";
import setupHandler from "../pages/api/auth/2fa/setup.js";
import verifyHandler from "../pages/api/auth/2fa/verify.js";
import { prisma } from "../lib/prisma.js";
import { verifyAccess } from "../lib/tokens.js";

function handlerToExpress(fn) {
  const express = require("express");
  const bodyParser = require("body-parser");
  const app = express();
  app.use(bodyParser.json());
  app.use("/", (req, res) => fn(req, res));
  return app;
}

describe("2FA APIs", () => {
  let signupServer, loginServer, setupServer, verifyServer;
  let accessToken, userId, secret;

  beforeAll(async () => {
    signupServer = handlerToExpress(signupHandler);
    loginServer = handlerToExpress(loginHandler);
    setupServer = handlerToExpress(setupHandler);
    verifyServer = handlerToExpress(verifyHandler);

    // Cleanup user
    await prisma.user.deleteMany({ where: { username: "henry" } });

    // Signup new user
    await request(signupServer)
      .post("/")
      .send({ username: "henry", password: "Strong@1234" });

    // Login
    const res = await request(loginServer)
      .post("/")
      .send({ username: "henry", password: "Strong@1234" });
    accessToken = res.body.access;

    // Extract userId
    const payload = JSON.parse(
      Buffer.from(accessToken.split(".")[1], "base64").toString()
    );
    userId = payload.sub;
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it("should return a secret and otpauth_url during setup", async () => {
    const res = await request(setupServer)
      .post("/")
      .set("Authorization", `Bearer ${accessToken}`);

    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty("otpauth_url");
    expect(res.body).toHaveProperty("base32");

    secret = res.body.base32;

    const dbUser = await prisma.user.findUnique({ where: { id: userId } });
    expect(dbUser.twoFASecret).toBe(secret);
    expect(dbUser.isTwoFAEnabled).toBe(false);
  });

  it("should reject setup without token", async () => {
    const res = await request(setupServer).post("/");
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "Missing access" });
  });

  it("should verify a valid OTP and enable 2FA", async () => {
    // Generate OTP from secret
    const speakeasy = (await import("speakeasy")).default;
    const token = speakeasy.totp({ secret, encoding: "base32" });

    const res = await request(verifyServer)
      .post("/")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({ otp: token });

    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty("success", true);
    expect(Array.isArray(res.body.backupCodes)).toBe(true);
    expect(res.body.backupCodes.length).toBe(10);

    const dbUser = await prisma.user.findUnique({ where: { id: userId } });
    expect(dbUser.isTwoFAEnabled).toBe(true);
  });

  it("should reject invalid OTP", async () => {
    const res = await request(verifyServer)
      .post("/")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({ otp: "000000" });

    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: "Invalid token" });
  });

  it("should enforce 2FA during login", async () => {
    // Try login without OTP
    const res = await request(loginServer)
      .post("/")
      .send({ username: "henry", password: "Strong@1234" });

    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "2FA required/invalid" });

    // Try login with valid OTP
    const speakeasy = (await import("speakeasy")).default;
    const otp = speakeasy.totp({ secret, encoding: "base32" });

    const res2 = await request(loginServer)
      .post("/")
      .send({ username: "henry", password: "Strong@1234", otp });

    expect(res2.status).toBe(200);
    expect(res2.body).toHaveProperty("access");
  });
});