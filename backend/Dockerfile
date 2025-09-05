# ---------- deps stage: ติดตั้ง dependencies + สร้าง Prisma Client ----------
FROM node:22-alpine AS deps
WORKDIR /app

# เครื่องมือคอมไพล์สำหรับแพ็กเกจเนทีฟ (เช่น bcrypt, sharp)
RUN apk add --no-cache python3 make g++ pkgconfig

# ติดตั้งเฉพาะโปรดักชัน deps
COPY package*.json ./
# กัน postinstall ของ Prisma ระหว่าง ci
ENV PRISMA_SKIP_POSTINSTALL=1
RUN npm ci --omit=dev --ignore-scripts

# สร้าง Prisma Client ล่วงหน้า (ต้องมี prisma ใน image)
COPY prisma ./prisma
RUN npx prisma generate --schema=./prisma/schema.prisma

# ---------- runner stage: เบาและพร้อมรันจริง ----------
FROM node:22-alpine AS runner
WORKDIR /app

# ไลบรารีรันไทม์ที่ Prisma ต้องใช้บน Alpine
RUN apk add --no-cache openssl libc6-compat

# โฟลเดอร์สำหรับไฟล์อัปโหลด + สิทธิ์ให้ user node
RUN mkdir -p /app/uploads && chown -R node:node /app

# ค่าดีฟอลต์เป็น production (จะ override ด้วย env ภายนอกก็ได้)
ENV NODE_ENV=production
ENV PORT=3001

# คัดลอก node_modules และ prisma จาก stage ก่อนหน้า
COPY --from=deps /app/node_modules ./node_modules
COPY --from=deps /app/prisma ./prisma

# คัดลอกซอร์สโค้ดที่เหลือ (แนะนำให้มี .dockerignore กัน node_modules/.env)
COPY . .

# ทำให้โฟลเดอร์อัปโหลดเป็น volume (ข้อมูลไม่หายเมื่ออัปเกรดคอนเทนเนอร์)
VOLUME ["/app/uploads"]

EXPOSE 3001
USER node
CMD ["node", "./src/server.js"]
