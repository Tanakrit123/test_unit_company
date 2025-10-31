require("dotenv").config();
const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const mysql = require("mysql2");
const bcrypt = require("bcrypt");
const app = express();
app.use(cors());
app.use(express.json());

const PORT = process.env.PORT;
const SECRET_KEY = process.env.SECRET_KEY;

const connect = mysql.createConnection({
  host: process.env.HOST,
  user: process.env.USER,
  password: process.env.PASSWORD,
  database: process.env.DATABASE,
});

connect.connect((err) => {
  if (err) {
    console.error("เกิดข้อผิดพลาด", err);
  } else {
    console.log("connect success");
  }
});
app.post("/login", (req, res) => {
  const { username, password } = req.body;

  connect.query(
    "SELECT * FROM users WHERE username = ?",
    [username],
    async (err, result) => {
      if (err) {
        console.error(err);
        return res.status(500).json({ message: "เกิดข้อผิดพลาดในเซิร์ฟเวอร์" });
      }

      if (result.length === 0) {
        return res
          .status(401)
          .json({ message: "username หรือ password ไม่ถูกต้อง" });
      }

      try {
        const user = result[0];
        const checkpassword = await bcrypt.compare(password, user.password);

        if (!checkpassword) {
          return res
            .status(401)
            .json({ message: "username หรือ password ไม่ถูกต้อง" });
        }

        const token = jwt.sign({ username: user.username }, SECRET_KEY, {
          expiresIn: "1h",
        });
        res.json({ message: "เข้าสู่ระบบสำเร็จ", token });
      } catch (error) {
        console.error(error);
        res.status(500).json({ message: "ไม่สามารถตรวจสอบรหัสผ่านได้" });
      }
    }
  );
});

app.post("/register", async (req, res) => {
  const { username, password, name, surname, age } = req.body;
  if (!username || !password || !name || !surname || !age) {
    return res.status(400).send("กรุณากรอก username และ password");
  }
  connect.query(
    "SELECT COUNT(*) AS cnt FROM users WHERE username = ?",
    [username],
    async (err, result) => {
      if (err) {
        console.error(err);
        return res.status(500).send("เกิดข้อผิดพลาดในเซิร์ฟเวอร์");
      }

      if (result[0].cnt > 0) {
        return res.status(400).send("user ซ้ำ");
      } else {
        try {
          const hashpass = await bcrypt.hash(password, 10);
          connect.query(
            "INSERT INTO users (username, password, name, surname, age) VALUES (?, ?, ?, ?, ?)",
            [username, hashpass, name, surname, age],
            (err2, result2) => {
              if (err2) {
                console.error(err2);
                return res.status(500).send("เกิดข้อผิดพลาดการเพิ่มผู้ใช้");
              }
              res.send("สมัครสมาชิกสำเร็จ");
            }
          );
        } catch (error) {
          console.error(error);
          res.status(500).send("ไม่สามารถเข้ารหัสรหัสผ่านได้");
        }
      }
    }
  );
});
function authentoken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];

  if (!token) return res.status(401).json({ message: "don't have token" });

  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) return res.status(403).json({ message: "token is wrong!" });
    req.user = user;
    next();
  });
}
app.get("/profile", authentoken, (req, res) => {
  const username = req.user.username;
  connect.query(
    "select username , name , surname , age from users where username = ?",
    [username],
    (err, result) => {
      if (err) {
        console.error(err);
        return res.status(500).json({ message: "เกิดข้อผิดพลาดบนเซิฟเวอร์" });
      } else if (result.length === 0) {
        return res.status(404).json({ message: "ไม่พบชื่อผู้ใช้" });
      }
      res.json({
        message: "ดึงข้อมูลสำเร็จ",
        user: result[0],
      });
    }
  );
});
app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}/`);
});
