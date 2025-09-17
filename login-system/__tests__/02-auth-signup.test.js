import request from "supertest";
import signupHandler from "../pages/api/auth/signup.js";
import prisma from "../lib/prisma.js";

// Utility to adapt Next.js API handler to Supertest
function handlerToExpress(fn) {
  const express = require("express");
  const bodyParser = require("body-parser");
  const app = express();
  app.use(bodyParser.json());
  app.post("/", (req, res) => fn(req, res));
  return app;
}

describe("Signup API", () => {
  let server;

  beforeAll(async () => {
    server = handlerToExpress(signupHandler);
    // Cleanup: remove test users if exist
    await prisma.user.deleteMany({ where: { username: { in: ["alice", "bob", "charlie"] } } });
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it("should signup a new user with valid password", async () => {
    const res = await request(server)
      .post("/")
      .send({ username: "alice", password: "Strong@1234" });

    expect(res.status).toBe(201);
    expect(res.body).toHaveProperty("user");
    expect(res.body.user).toHaveProperty("id");
    expect(res.body.user).toMatchObject({ username: "alice" });

    // Ensure password is hashed in DB
    const user = await prisma.user.findUnique({ where: { username: "alice" } });
    expect(user).not.toBeNull();
    expect(user.password).not.toBe("Strong@1234"); // hashed
  });

  it("should reject weak password", async () => {
    const res = await request(server)
      .post("/")
      .send({ username: "bob", password: "123" });

    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: "password too weak" });
  });

  it("should reject duplicate username", async () => {
    // First create a user
    await request(server)
      .post("/")
      .send({ username: "charlie", password: "Strong@1234" });
    
    // Try to signup Charlie again
    const res = await request(server)
      .post("/")
      .send({ username: "charlie", password: "Strong@1234" });

    expect(res.status).toBe(409);
    expect(res.body).toEqual({ error: "username taken" });
  });

  it("should reject missing fields", async () => {
    const res = await request(server).post("/").send({});
    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: "username & password required" });
  });
});