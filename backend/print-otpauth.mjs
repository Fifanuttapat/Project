import { prisma } from "./src/prisma.js";
import { decrypt } from "./src/security/crypto.js";
import { toOtpAuthURL } from "./src/security/totp.js";

const user = await prisma.user.findUnique({ where: { id: 1 }, select: { email: true }});
const rec  = await prisma.mfaTotpSecret.findUnique({ where: { userId: 1 }});
if (!user || !rec) { console.log("NO_SECRET"); process.exit(1); }

const secret = decrypt(rec.secretEnc);
const url = toOtpAuthURL({ userEmail: user.email, secretBase32: secret, issuer: process.env.OTP_ISSUER || "PetMatch" });
console.log(url);
await prisma.$disconnect();
