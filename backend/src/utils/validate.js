// src/utils/validate.js
import { ZodError } from "zod";

export function validate(schemas = {}) {
  return (req, res, next) => {
    try {
      if (schemas.body) req.body = schemas.body.parse(req.body);
      if (schemas.query) req.query = schemas.query.parse(req.query);
      if (schemas.params) req.params = schemas.params.parse(req.params);
      if (schemas.headers) req.headers = schemas.headers.parse(req.headers);
      return next();
    } catch (err) {
      if (err instanceof ZodError) {
        return res.status(400).json({ message: "Validation failed", issues: err.issues });
      }
      return next(err);
    }
  };
}
