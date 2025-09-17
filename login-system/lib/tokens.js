import jwt from "jsonwebtoken";
import { randomUUID } from "crypto";

const ACCESS_TTL = "15m";      // short
const REFRESH_TTL = "30d";     // long

export const signAccess = (user, jti) =>
  jwt.sign({ sub: user.id, role: user.role, jti }, process.env.ACCESS_SECRET, { expiresIn: ACCESS_TTL });

export const signRefresh = (user, jti) =>
  jwt.sign({ sub: user.id, jti }, process.env.REFRESH_SECRET, { expiresIn: REFRESH_TTL });

export const newJti = () => randomUUID();

export const verifyAccess = (token) => jwt.verify(token, process.env.ACCESS_SECRET);
export const verifyRefresh = (token) => jwt.verify(token, process.env.REFRESH_SECRET);