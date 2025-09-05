// src/middleware/reqContext.js
export function attachReqContext(req, res, next) {
  getReqContext(req, res);
  next();
}
