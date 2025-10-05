  // server.js
  const express = require("express");
  const mysql = require("mysql2");
  const bcrypt = require("bcryptjs");
  const jwt = require("jsonwebtoken");
  const nodemailer = require("nodemailer");
  const cors = require("cors");

  const app = express();
  app.use(express.json());
  app.use(cors());

  // 🔹 Koneksi ke MySQL
  const db = mysql.createConnection({
    host: "localhost",
    user: "root", // ganti sesuai user MySQL
    password: "", // ganti sesuai password MySQL
    database: "pekan6", // ganti sesuai nama database
  });

  db.connect((err) => {
    if (err) {
      console.error("❌ Database connection failed:", err);
    } else {
      console.log("✅ Connected to MySQL database");
    }
  });

  // 🔑 Secret key untuk JWT
  const JWT_SECRET = "jwt_login_secret"; // ganti pakai ENV variable
  const RESET_SECRET = "jwt_reset_secret"; // secret khusus reset password

  /* ===================== ROUTES ===================== */

  // 🟢 Register User
  app.post("/register", async (req, res) => {
    const { firstName, lastName, email, password, gender, dateOfBirth, phone } =
      req.body;

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    const sql = `INSERT INTO users 
      (firstName, lastName, email, password, gender, dateOfBirth, phone) 
      VALUES (?, ?, ?, ?, ?, ?, ?)`;

    db.query(
      sql,
      [firstName, lastName, email, hashedPassword, gender, dateOfBirth, phone],
      (err, result) => {
        if (err) return res.status(500).json({ error: err });
        res.json({
          message: "✅ User registered successfully",
          userId: result.insertId,
        });
      }
    );
  });

  // 🟢 Login User
  app.post("/login", (req, res) => {
    const { email, password } = req.body;

    db.query(
      "SELECT * FROM users WHERE email = ?",
      [email],
      async (err, results) => {
        if (err) return res.status(500).send(err);
        if (results.length === 0)
          return res.status(404).json({ message: "❌ User not found" });

        const user = results[0];
        const isMatch = await bcrypt.compare(password, user.password);

        if (!isMatch) {
          return res.status(400).json({ message: "❌ Invalid credentials" });
        }

        // Buat token login
        const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, {
          expiresIn: "1h",
        });

        res.json({
          message: "✅ Login successful",
          token,
          user: {
            id: user.id,
            firstName: user.firstName,
            lastName: user.lastName,
            email: user.email,
          },
        });
      }
    );
  });

  // 🟢 Forgot Password
  app.post("/forgot-password", (req, res) => {
    const { email } = req.body;

    db.query("SELECT * FROM users WHERE email = ?", [email], (err, results) => {
      if (err) return res.status(500).send(err);
      if (results.length === 0)
        return res.status(404).json({ message: "❌ Email not found" });

      const token = jwt.sign({ email }, RESET_SECRET, { expiresIn: "15m" });
      const expiry = new Date(Date.now() + 15 * 60 * 1000);

      db.query(
        "UPDATE users SET reset_token = ?, reset_expiry = ? WHERE email = ?",
        [token, expiry, email]
      );

      // Nodemailer config
      const transporter = nodemailer.createTransport({
        service: "gmail",
        auth: {
          user: "youremail@gmail.com", // ganti dengan email kamu
          pass: "your-app-password", // gunakan App Password Gmail
        },
      });

      const resetLink = `http://localhost:3000/reset-password/${token}`;

      const mailOptions = {
        from: "youremail@gmail.com",
        to: email,
        subject: "Reset Password",
        text: `Klik link ini untuk reset password: ${resetLink}`,
      };

      transporter.sendMail(mailOptions, (err, info) => {
        if (err) return res.status(500).send(err);
        res.json({ message: "📧 Reset link sent to your email" });
      });
    });
  });

  // 🟢 Reset Password
  app.post("/reset-password/:token", async (req, res) => {
    const { token } = req.params;
    const { newPassword } = req.body;

    try {
      const decoded = jwt.verify(token, RESET_SECRET);

      db.query(
        "SELECT * FROM users WHERE email = ? AND reset_token = ?",
        [decoded.email, token],
        async (err, results) => {
          if (err) return res.status(500).send(err);
          if (results.length === 0)
            return res
              .status(400)
              .json({ message: "❌ Invalid or expired token" });

          const user = results[0];
          if (new Date(user.reset_expiry) < new Date()) {
            return res.status(400).json({ message: "❌ Token expired" });
          }

          const hashedPassword = await bcrypt.hash(newPassword, 10);

          db.query(
            "UPDATE users SET password = ?, reset_token = NULL, reset_expiry = NULL WHERE email = ?",
            [hashedPassword, decoded.email],
            (err) => {
              if (err) return res.status(500).send(err);
              res.json({ message: "✅ Password reset successfully" });
            }
          );
        }
      );
    } catch (err) {
      return res.status(400).json({ message: "❌ Invalid or expired token" });
    }
  });

  /* ===================== START SERVER ===================== */
  const PORT = 5000;
  app.listen(PORT, () =>
    console.log(`🚀 Server running on http://localhost:${PORT}`)
  );
