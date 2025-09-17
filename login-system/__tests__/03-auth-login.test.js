import request from "supertest";
import loginHandler from "../pages/api/auth/login.js";
import signupHandler from "../pages/api/auth/signup.js";
import prisma from "../lib/prisma.js";

// Utility: wrap Next.js API handler for Supertest
function handlerToExpress(fn) {
  const express = require("express");
  const bodyParser = require("body-parser");
  const app = express();
  app.use(bodyParser.json());
  app.post("/", (req, res) => fn(req, res));
  return app;
}

describe("Login API", () => {
  let loginServer, signupServer;

  beforeAll(async () => {
    loginServer = handlerToExpress(loginHandler);
    signupServer = handlerToExpress(signupHandler);

    // Cleanup: delete old test users
    await prisma.user.deleteMany({ where: { username: { in: ["charlie", "testuser", "loginuser"] } } });

    // Wait a bit for cleanup to complete
    await new Promise(resolve => setTimeout(resolve, 100));

    // Signup fresh user for login tests directly using prisma
    const hashedPassword = await require('bcrypt').hash("Strong@1234", 10);
    await prisma.user.create({
      data: {
        username: "loginuser",
        password: hashedPassword
      }
    });
    
    console.log("User created directly in database");
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it("should login successfully with valid credentials", async () => {
    // Create user directly in this test to ensure it exists
    const hashedPassword = await require('bcrypt').hash("Strong@1234", 10);
    await prisma.user.create({
      data: {
        username: "loginuser2",
        password: hashedPassword
      }
    });
    
    const res = await request(loginServer)
      .post("/")
      .send({ username: "loginuser2", password: "Strong@1234" });

    console.log("Login response status:", res.status);
    console.log("Login response body:", res.body);

    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty("accessToken");
    expect(typeof res.body.accessToken).toBe("string");
    expect(res.body).toHaveProperty("user");
    expect(res.body.user.username).toBe("loginuser2");

    // Check refresh cookie
    const cookies = res.headers["set-cookie"];
    expect(cookies).toBeDefined();
    const refreshCookie = cookies.find(cookie => cookie.includes("refresh_token"));
    expect(refreshCookie).toMatch(/refresh_token=.*HttpOnly/);
    
    // Cleanup
    await prisma.user.delete({ where: { username: "loginuser2" } });
  });

  it("should reject login with wrong password", async () => {
    const res = await request(loginServer)
      .post("/")
      .send({ username: "loginuser", password: "WrongPassword" });

    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "invalid credentials" });
  });

  it("should reject login with missing fields", async () => {
    const res = await request(loginServer)
      .post("/")
      .send({ username: "loginuser" }); // no password

    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: "username & password required" });
  });

  it("should handle non-existent user", async () => {
    const res = await request(loginServer)
      .post("/")
      .send({ username: "nonexistent", password: "Strong@1234" });

    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "invalid credentials" });
  });
});