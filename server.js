const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

const ADMIN_USERNAME = process.env.ADMIN_USERNAME || "ADMIN";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "505FGq";
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");
const USERS_FILE = path.join(DATA_DIR, "users.json");

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

function ensureDataFile() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(USERS_FILE)) {
    fs.writeFileSync(USERS_FILE, JSON.stringify([], null, 2), "utf8");
  }
}

function readUsers() {
  ensureDataFile();
  try {
    const raw = fs.readFileSync(USERS_FILE, "utf8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (err) {
    return [];
  }
}

function writeUsers(users) {
  ensureDataFile();
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2), "utf8");
}

function hashPassword(password) {
  return crypto.createHash("sha256").update(password, "utf8").digest("hex");
}

function nowThai() {
  return new Date().toLocaleString("th-TH", { timeZone: "Asia/Bangkok" });
}

app.post("/api/register", (req, res) => {
  try {
    const cleanUser = String(req.body.username || "").trim();
    const cleanEmail = String(req.body.email || "").trim().toLowerCase();
    const cleanPass = String(req.body.password || "").trim();

    if (!cleanUser || !cleanEmail || !cleanPass) {
      return res.json({ success: false, message: "กรุณากรอกข้อมูลให้ครบทุกช่อง" });
    }
    if (cleanUser.length < 3) {
      return res.json({ success: false, message: "ชื่อผู้ใช้ต้องมีอย่างน้อย 3 ตัวอักษร" });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return res.json({ success: false, message: "รูปแบบอีเมลไม่ถูกต้อง" });
    }
    if (cleanPass.length < 6) {
      return res.json({ success: false, message: "รหัสผ่านต้องมีอย่างน้อย 6 ตัวอักษร" });
    }
    if (cleanUser.toUpperCase() === ADMIN_USERNAME.toUpperCase()) {
      return res.json({ success: false, message: "ไม่สามารถใช้ชื่อผู้ใช้นี้ได้" });
    }

    const users = readUsers();
    const exists = users.some(
      (u) =>
        String(u.username).toLowerCase() === cleanUser.toLowerCase() ||
        String(u.email).toLowerCase() === cleanEmail
    );
    if (exists) {
      return res.json({ success: false, message: "ชื่อผู้ใช้หรืออีเมลนี้ถูกใช้งานแล้ว" });
    }

    const timestamp = nowThai();
    const newUser = {
      username: cleanUser,
      email: cleanEmail,
      passwordHash: hashPassword(cleanPass),
      role: "สมาชิกทั่วไป",
      createdAt: timestamp,
      lastLogin: timestamp
    };

    users.push(newUser);
    writeUsers(users);

    return res.json({
      success: true,
      message: "สมัครบัญชีและบันทึกข้อมูลสำเร็จ",
      userData: {
        name: newUser.username,
        email: newUser.email,
        role: newUser.role,
        lastLogin: newUser.lastLogin
      }
    });
  } catch (err) {
    return res.json({ success: false, message: "เกิดข้อผิดพลาดในการบันทึกข้อมูล: " + err.message });
  }
});

app.post("/api/login", (req, res) => {
  try {
    const cleanUser = String(req.body.username || "").trim();
    const cleanPass = String(req.body.password || "").trim();

    if (!cleanUser || !cleanPass) {
      return res.json({ success: false, message: "กรุณากรอกชื่อผู้ใช้และรหัสผ่าน" });
    }

    const timestamp = nowThai();

    if (cleanUser.toUpperCase() === ADMIN_USERNAME.toUpperCase() && cleanPass === ADMIN_PASSWORD) {
      return res.json({
        success: true,
        message: "เข้าสู่ระบบผู้ดูแลสำเร็จ",
        userData: {
          name: "ADMINISTRATOR",
          email: "admin@system.local",
          role: "ผู้ดูแลระบบสูงสุด",
          lastLogin: timestamp
        }
      });
    }

    const users = readUsers();
    const passHash = hashPassword(cleanPass);
    const idx = users.findIndex(
      (u) =>
        (String(u.username).toLowerCase() === cleanUser.toLowerCase() ||
          String(u.email).toLowerCase() === cleanUser.toLowerCase()) &&
        u.passwordHash === passHash
    );

    if (idx !== -1) {
      users[idx].lastLogin = timestamp;
      writeUsers(users);

      return res.json({
        success: true,
        message: "เข้าสู่ระบบสำเร็จ",
        userData: {
          name: users[idx].username,
          email: users[idx].email,
          role: users[idx].role || "สมาชิกทั่วไป",
          lastLogin: timestamp
        }
      });
    }

    return res.json({ success: false, message: "ชื่อผู้ใช้ อีเมล หรือรหัสผ่านไม่ถูกต้อง" });
  } catch (err) {
    return res.json({ success: false, message: "เกิดข้อผิดพลาดในการตรวจสอบสิทธิ์: " + err.message });
  }
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

ensureDataFile();
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
