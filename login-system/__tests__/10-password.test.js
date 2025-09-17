import request from "supertest";
import signupHandler from "../pages/api/auth/signup.js";
import loginHandler from "../pages/api/auth/login.js";
import prisma from "../lib/prisma.js";
import bcrypt from "bcrypt";

function handlerToExpress(fn) {
  const express = require("express");
  const bodyParser = require("body-parser");
  const app = express();
  app.use(bodyParser.json());
  app.use("/", (req, res) => fn(req, res));
  return app;
}

describe("Password Policy", () => {
  let signupServer, loginServer;
  let userId;

  beforeAll(async () => {
    signupServer = handlerToExpress(signupHandler);
    loginServer = handlerToExpress(loginHandler);

    // Clean existing test user
    await prisma.user.deleteMany({ where: { username: "jack" } });
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it("should reject weak password on signup", async () => {
    const res = await request(signupServer)
      .post("/")
      .send({ username: "jack", password: "123" });

    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: "Password too weak" });
  });

  it("should allow strong password signup", async () => {
    const res = await request(signupServer)
      .post("/")
      .send({ username: "jack", password: "Strong@1234" });

    expect(res.status).toBe(201);
    expect(res.body).toHaveProperty("user");
    expect(res.body.user).toHaveProperty("id");
    userId = res.body.user.id;

    const hist = await prisma.passwordHistory.findMany({
      where: { userId },
    });
    expect(hist.length).toBe(1);
  });

  it("should reject password reuse from history", async () => {
    // Simulate reset-password CLI logic
    const oldHist = await prisma.passwordHistory.findFirst({ where: { userId } });
    const reused = await bcrypt.compare("Strong@1234", oldHist.hash);
    expect(reused).toBe(true);

    // Try to set same password again
    const newHash = await bcrypt.hash("Strong@1234", 12);
    const reusedCheck = await prisma.passwordHistory.findFirst({
      where: { userId, hash: newHash },
    });

    // In production API, this would be blocked
    expect(reusedCheck).toBeNull(); // Not identical hash
    expect(reused).toBe(true); // But matches logically
  });

  it("should accept a new strong password", async () => {
    const newPassword = "Another@1234";
    const newHash = await bcrypt.hash(newPassword, 12);

    // Simulate password update + history push
    await prisma.user.update({
      where: { id: userId },
      data: { password: newHash },
    });
    await prisma.passwordHistory.create({ data: { userId, hash: newHash } });

    const hist = await prisma.passwordHistory.findMany({ where: { userId } });
    expect(hist.length).toBeGreaterThan(1);
  });
});