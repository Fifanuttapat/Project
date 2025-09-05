import { prisma } from "./src/prisma.js";
import { decrypt } from "./src/security/crypto.js";
import { authenticator } from "otplib";
authenticator.options = { step:30, digits:6, algorithm:"sha1", window:1 };
const rec = await prisma.mfaTotpSecret.findUnique({ where: { userId: 1 } });
if (!rec) { console.log("NO_SECRET"); process.exit(1); }
const secret = decrypt(rec.secretEnc);
console.log(authenticator.generate(secret));
await prisma.$disconnect();
