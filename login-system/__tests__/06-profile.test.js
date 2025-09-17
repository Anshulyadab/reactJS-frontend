import request from "supertest";
import signupHandler from "../pages/api/auth/signup.js";
import loginHandler from "../pages/api/auth/login.js";
import meHandler from "../pages/api/v1/user/me.js";
import updateHandler from "../pages/api/v1/user/update.js";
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

describe("Profile APIs", () => {
  let signupServer, loginServer, meServer, updateServer;
  let accessToken;

  beforeAll(async () => {
    signupServer = handlerToExpress(signupHandler);
    loginServer = handlerToExpress(loginHandler);
    meServer = handlerToExpress(meHandler);
    updateServer = handlerToExpress(updateHandler);

    // Clean up any existing test data
    await prisma.user.deleteMany({
      where: { username: "frank" }
    });

    // Create test user
    const signupRes = await request(signupServer)
      .post("/")
      .send({ username: "frank", password: "Strong@1234" });

    // Login to get access token
    const loginRes = await request(loginServer)
      .post("/")
      .send({ username: "frank", password: "Strong@1234" });

    accessToken = loginRes.body.accessToken;
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it("should return profile for authenticated user", async () => {
    const res = await request(meServer)
      .get("/")
      .set("Authorization", `Bearer ${accessToken}`);

    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty("id");
    expect(res.body).toHaveProperty("username", "frank");
    expect(res.body).toHaveProperty("role", "user");
    expect(res.body).toHaveProperty("profile");
    // Profile is null when no profile record exists
    expect(res.body.profile).toBe(null);
  });

  it("should reject request without access token", async () => {
    const res = await request(meServer).get("/");
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: "Access token required" });
  });

  it("should update profile fields", async () => {
    const res = await request(updateServer)
      .put("/")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({
        name: "Frank D",
        bio: "Hello from Frank!",
        role: "admin", // disallowed field, should be ignored
      });

    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty("success", true);
    expect(res.body.profile).toMatchObject({
      name: "Frank D",
      bio: "Hello from Frank!",
    });

    // Ensure role was not changed
    const user = await prisma.user.findUnique({ where: { username: "frank" } });
    expect(user.role).toBe("user");
  });
});