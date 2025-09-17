import request from "supertest";
import loginHandler from "../pages/api/auth/login.js";
import signupHandler from "../pages/api/auth/signup.js";
import prisma from "../lib/prisma.js";

function handlerToExpress(fn) {
  const express = require("express");
  const bodyParser = require("body-parser");
  const app = express();

  // Simulate helmet + rate limiter already applied in your app middleware
  app.use(bodyParser.json());
  app.use("/", (req, res) => fn(req, res));
  return app;
}

describe("Security Middleware", () => {
  let loginServer, signupServer;
  let testUser = { username: "kate", password: "Strong@1234" };

  beforeAll(async () => {
    loginServer = handlerToExpress(loginHandler);
    signupServer = handlerToExpress(signupHandler);

    // Cleanup user
    await prisma.user.deleteMany({ where: { username: testUser.username } });

    // Create user
    await request(signupServer).post("/").send(testUser);
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it("should include security headers in response", async () => {
    const res = await request(loginServer)
      .post("/")
      .send(testUser);

    expect(res.status).toBe(200);

    const headers = res.headers;
    expect(headers).toHaveProperty("strict-transport-security");
    expect(headers).toHaveProperty("x-content-type-options", "nosniff");
    expect(headers).toHaveProperty("x-frame-options", "SAMEORIGIN");
  });

  it("should set refresh cookie with secure flags", async () => {
    const res = await request(loginServer)
      .post("/")
      .send(testUser);

    const cookie = res.headers["set-cookie"][0];
    expect(cookie).toMatch(/HttpOnly/);
    expect(cookie).toMatch(/Secure/);
    expect(cookie).toMatch(/SameSite=Strict/);
  });

  it("should block too many failed login attempts", async () => {
    let res;
    for (let i = 0; i < 7; i++) {
      res = await request(loginServer)
        .post("/")
        .send({ username: testUser.username, password: "WrongPass" });
    }
    expect(res.status).toBe(429);
    expect(res.body).toEqual({ error: "Too many requests" });
  });
});